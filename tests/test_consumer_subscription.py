#!/usr/bin/env python3
"""Consumer subscription decisions through a verified HTTPS service."""
import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--server', required=True)
    p.add_argument('--testdata', required=True)
    p.add_argument('--backend', required=True)
    p.add_argument('--opt', required=True)
    args = p.parse_args()
    root = Path(__file__).resolve().parent.parent
    state = dict(fault='', requests=[], forwarded=[], active=True)
    class Policy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            state['requests'].append((self.path, dict(self.headers), req))
            now = int(time.time())
            doc = dict(subject=req['subject'], feature=req['feature'], active=state['active'],
                       notBefore=now-10, expiresAt=now+60)
            fault = state['fault']
            if fault == 'subject': doc['subject'] = 'other'
            if fault == 'feature': doc['feature'] = 'other'
            if fault == 'start': doc['notBefore'] = now
            if fault == 'future': doc['notBefore'] = now+30
            if fault == 'expired': doc['expiresAt'] = now-1
            if fault == 'boundary': doc['expiresAt'] = now
            if fault == 'bad-window': doc['expiresAt'] = doc['notBefore']
            if fault == 'bad-active': doc['active'] = 'true'
            if fault == 'extra': doc['extra'] = True
            if fault == 'large': doc['extra'] = 'x' * 3000
            if fault == 'delay': time.sleep(1.5)
            data = json.dumps(doc).encode()
            if fault == 'malformed': data = b'{'
            if fault == 'duplicate': data = data[:-1] + b',"active":true}'
            try:
                self.send_response(500 if fault == 'http' else 200)
                self.send_header('Content-Type', 'text/plain' if fault == 'type' else 'application/json')
                if fault == 'duplicate-type': self.send_header('Content-Type', 'application/json')
                if fault == 'encoding': self.send_header('Content-Encoding', 'gzip')
                if fault == 'connection': self.send_header('Connection', 'X-Injected')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (OSError, ssl.SSLError): pass
        def log_message(self, *args): pass
    class Backend(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            state['forwarded'].append((self.path, dict(self.headers)))
            self.send_response(204)
            self.end_headers()
        def log_message(self, *args): pass
    policy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Policy)
    backend = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Backend)
    cert = str(Path(args.testdata) / 'localhost_cert.pem')
    key = str(Path(args.testdata) / 'localhost_key.pem')
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    policy.socket = server_tls.wrap_socket(policy.socket, server_side=True)
    for service in (policy, backend): threading.Thread(target=service.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=policy.server_port, serverName='localhost', caFile=cert, path='/subscription')
    registry = dict(version=1, consumers=[dict(id=x, enabled=True, groups=[]) for x in ('alice', 'bob')],
                    credentials=[dict(id=keyid, consumerId=owner, method='bearer', secret=secret, enabled=True)
                                 for keyid, owner, secret in [('a1','alice','alice-old'), ('a2','alice','alice-new'), ('b1','bob','bob-key')]])
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'middleware').mkdir()
            shutil.copy(root / 'examples/middleware/subscription.rut', tmp / 'middleware/subscription.rut')
            source = (root / 'examples/consumer-subscription-auth.rut').read_text().replace(':9000"', f':{backend.server_port}"')
            (tmp / 'gateway.rut').write_text(source)
            log = tmp / 'log'
            env = dict(os.environ, AUTH_REGISTRY=json.dumps(registry), SUBSCRIPTION_ENDPOINT=json.dumps(endpoint))
            with log.open('wb') as output:
                proc = subprocess.Popen([args.server, '0', str(tmp / 'gateway.rut'), '--backend', args.backend,
                                         '--opt', args.opt, '--shards', '1', '--no-pin', '--drain', '0', '--h2',
                                         '--tls-cert', cert, '--tls-key', key], env=env, stdout=output, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 45
                    port = None
                    while time.monotonic() < deadline:
                        text = log.read_bytes()
                        found = re.search(rb'Listening on port ([0-9]+) with', text)
                        if found:
                            port = int(found.group(1)); break
                        if proc.poll() is not None:
                            if args.backend == 'io_uring' and b'io_uring is unavailable' in text: return 77
                            raise AssertionError(text.decode(errors='replace'))
                        time.sleep(.025)
                    assert port, log.read_text()
                    client = ssl.create_default_context(cafile=cert)
                    h2 = ssl.create_default_context(cafile=cert); h2.set_alpn_protocols(['h2'])
                    names = ('Authorization', 'Proxy-Authorization', 'Cookie', 'X-API-Key', 'X-Consumer-ID', 'X-Credential-ID', 'X-Consumer-Username', 'X-Consumer-Group', 'X-Consumer-Groups', 'X-Authenticated-User', 'X-Authenticated-Groups')
                    def call(token='alice-old', path='/report'):
                        c = http.client.HTTPSConnection('localhost', port, context=client, timeout=5)
                        headers = {name: 'forged' for name in names}
                        headers['Authorization'] = 'Bearer '+token
                        c.request('GET', path, headers=headers)
                        r = c.getresponse(); status = r.status; r.read(); c.close(); return status
                    assert call('bad') == 401
                    assert not state['requests']
                    assert call() == 204
                    assert call('alice-new') == 204
                    assert call('bob-key') == 204
                    assert state['requests'][-1][2] == dict(subject='bob', feature='reports')
                    assert all(path == '/subscription' and set(req) == {'subject', 'feature'} and
                               not any(k.lower() in {n.lower() for n in names} for k in headers)
                               for path, headers, req in state['requests'])
                    assert all(path == '/report' and not any(k.lower() in {n.lower() for n in names} for k in headers)
                               for path, headers in state['forwarded'])
                    state['fault'] = 'start'
                    assert call() == 204
                    state['fault'] = ''
                    before = len(state['forwarded'])
                    state['active'] = False
                    assert call() == 403
                    state['active'] = True
                    assert call() == 204
                    before += 1
                    for fault, expected in [('subject',503), ('feature',503), ('future',403), ('expired',403),
                                            ('boundary',403), ('bad-window',503), ('bad-active',503), ('malformed',503),
                                            ('duplicate',503), ('extra',503), ('large',503), ('http',503), ('type',503), ('duplicate-type',503),
                                            ('encoding',503), ('connection',503), ('delay',503)]:
                        state['fault'] = fault
                        assert call() == expected, fault
                        assert len(state['forwarded']) == before, fault
                    state['fault'] = ''
                    h2_headers = [(name.lower(), 'forged') for name in names if name != 'Authorization'] + [('authorization', 'Bearer alice-old')]
                    count = len(state['forwarded'])
                    assert h2_request(port, '/report', [('authorization','Bearer alice-old'), ('authorization','Bearer alice-old')], tls_context=h2)[0] == 401
                    assert len(state['forwarded']) == count
                    state['active'] = False
                    assert h2_request(port, '/report', [('authorization','Bearer alice-old')], tls_context=h2)[0] == 403
                    state['active'] = True
                    state['fault'] = 'subject'
                    assert h2_request(port, '/report', [('authorization','Bearer alice-old')], tls_context=h2)[0] == 503
                    assert len(state['forwarded']) == before
                    state['fault'] = ''
                    assert h2_request(port, '/report', h2_headers, tls_context=h2)[0] == 204
                    assert not any(k.lower() in {n.lower() for n in names} for k in state['forwarded'][-1][1])
                    assert call() == 204
                finally:
                    proc.terminate()
                    try: proc.wait(5)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    finally:
        for service in (policy, backend): service.shutdown(); service.server_close()
    return 0


if __name__ == '__main__': raise SystemExit(main())
