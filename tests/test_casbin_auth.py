#!/usr/bin/env python3
"""Pinned domain-RBAC contract over verified TLS, with an independent model fixture."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request


def load_policy(path):
    with path.open(newline='') as f:
        rows = [tuple(x.strip() for x in row) for row in csv.reader(f) if row]
    policies = tuple(row[1:] for row in rows if row[0] == 'p')
    roles = tuple(row[1:] for row in rows if row[0] == 'g')
    assert all(len(row) == 5 and row[-1] in ('allow', 'deny') for row in policies)
    assert all(len(row) == 3 for row in roles)
    assert len(rows) == len(policies) + len(roles)
    return policies, roles


def evaluate(snapshot, request):
    # This fixture deliberately implements only the fixed model in model.conf;
    # the expected matrix below is specified independently of this evaluator.
    policies, roles = snapshot
    subject, domain, obj, action = (request[k] for k in ('subject', 'tenant', 'resource', 'action'))
    matches = [effect for role, dom, target, act, effect in policies
               if dom == domain and target == obj and act == action and
               (subject == role or (subject, role, domain) in roles)]
    return 'allow' in matches and 'deny' not in matches


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()
    examples = Path(__file__).resolve().parent.parent / 'examples'
    snapshots = {name: load_policy(examples / 'casbin' / f'{name}.csv') for name in ('policy-v1', 'policy-v2')}
    lock = threading.Lock()
    state = dict(revision='policy-v1', fault='', requests=[], forwarded=[])
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    class Policy(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            try:
                request = json.loads(body)
                assert set(request) == {'subject', 'tenant', 'resource', 'action', 'model', 'revision'}
            except (ValueError, AssertionError):
                self.send_error(400)
                return
            with lock:
                revision, fault = state['revision'], state['fault']
                state['requests'].append((self.path, dict(self.headers), request))
            # Capture one immutable snapshot once per request. The revision is
            # returned from that same snapshot, not independently read later.
            snapshot = snapshots[revision]
            if fault == 'hold':
                entered.set()
                release.wait(3)
                finished.set()
            response = dict(request, model='domain-rbac-v1', revision=revision,
                            allow=evaluate(snapshot, request))
            if fault.startswith('wrong-'):
                response[fault[6:]] = 'mismatch'
                response['allow'] = True
            if fault == 'missing-allow':
                response.pop('allow')
            if fault == 'wrong-allow':
                response['allow'] = 'true'
            data = json.dumps(response).encode()
            if fault == 'malformed': data = b'{'
            if fault == 'duplicate': data = data[:-1] + b',"allow":true}'
            if fault == 'alias': data = data[:-1] + b',"\\u0061llow":true}'
            try:
                if fault == 'truncated':
                    self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}')
                    self.close_connection = True
                    return
                self.send_response(500 if fault == 'http-error' else 200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)
            except (OSError, ssl.SSLError):
                pass

        def log_message(self, *unused):
            pass

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            with lock:
                state['forwarded'].append(dict(self.headers))
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *unused):
            pass

    policy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Policy)
    upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                            str(Path(args.testdata) / 'localhost_key.pem'))
    policy.socket = context.wrap_socket(policy.socket, server_side=True)
    for service in (policy, upstream):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    endpoint = dict(address='127.0.0.1', port=policy.server_port, serverName='localhost',
                    caFile=str(Path(args.testdata) / 'localhost_cert.pem'), path='/casbin/enforce')
    try:
        with tempfile.TemporaryDirectory(prefix='rut-casbin-') as directory:
            root = Path(directory)
            (root / 'middleware').mkdir()
            for name in ('auth.rut', 'casbin.rut'):
                shutil.copyfile(examples / 'middleware' / name, root / 'middleware' / name)
            source = (examples / 'casbin-auth.rut').read_text().replace(':9000"', f':{upstream.server_port}"')
            # This test-only route exposes selector combinations to the matrix.
            # Production routes must derive them from trusted authentication and policy.
            source += '''
route POST "/probe" {
    guard let input = json.parse(req.body) else { return 400 }
    let subject = json.string(json.get(input, "/subject").or(input)).or("")
    let tenant = json.string(json.get(input, "/tenant").or(input)).or("")
    let resource = json.string(json.get(input, "/resource").or(input)).or("")
    let action = json.string(json.get(input, "/action").or(input)).or("")
    let revision = json.string(json.get(input, "/revision").or(input)).or("")
    guard let request = casbin.request(subject, tenant, resource, action, revision) else { return 503 }
    let pending = httpCall(env("CASBIN_ENDPOINT"), request, 1000)
    guard let reply = pending else { return 503 }
    let allowed = casbin.requireAllow(reply, subject, tenant, resource, action, revision)
    return 204
}
route GET "/untrusted" {
    guard let request = casbin.request("alice", "tenant-a", "report", "read", "policy-v1") else { return 503 }
    let pending = httpCall(env("CASBIN_UNTRUSTED"), request, 1000)
    guard let reply = pending else { return 503 }
    let allowed = casbin.requireAllow(reply, "alice", "tenant-a", "report", "read", "policy-v1")
    return 204
}
'''
            program, log = root / 'gateway.rut', root / 'gateway.log'
            program2, log2 = root / 'gateway-v2.rut', root / 'gateway-v2.log'
            program.write_text(source)
            program2.write_text(source)
            env = dict(os.environ, RUT_API_KEY='local-secret', CASBIN_POLICY_REVISION='policy-v1',
                       CASBIN_ENDPOINT=json.dumps(endpoint),
                       CASBIN_UNTRUSTED=json.dumps(dict(endpoint, serverName='wrong.invalid')))
            client = ssl.create_default_context(cafile=endpoint['caFile'])
            h2 = ssl.create_default_context(cafile=endpoint['caFile'])
            h2.set_alpn_protocols(['h2'])
            with log.open('wb') as output, log2.open('wb') as output2:
                process = subprocess.Popen([args.server, '0', str(program), '--backend', args.backend,
                                            '--shards', '2', '--no-pin', '--drain', '0', '--h2',
                                            '--tls-cert', endpoint['caFile'],
                                            '--tls-key', str(Path(args.testdata) / 'localhost_key.pem')],
                                           env=env, stdout=output, stderr=subprocess.STDOUT)
                env2 = dict(env, CASBIN_POLICY_REVISION='policy-v2')
                process2 = subprocess.Popen([args.server, '0', str(program2), '--backend', args.backend,
                                             '--shards', '2', '--no-pin', '--drain', '0', '--h2',
                                             '--tls-cert', endpoint['caFile'],
                                             '--tls-key', str(Path(args.testdata) / 'localhost_key.pem')],
                                            env=env2, stdout=output2, stderr=subprocess.STDOUT)
                try:
                    port = None
                    deadline = time.monotonic() + 45
                    while time.monotonic() < deadline:
                        startup = log.read_bytes()
                        match = re.search(rb'Listening on port ([0-9]+) with', startup)
                        if match:
                            port = int(match.group(1))
                            break
                        if process.poll() is not None:
                            if args.backend == 'io_uring' and b'io_uring is unavailable' in startup:
                                return 77
                            raise AssertionError(startup.decode(errors='replace'))
                        time.sleep(.025)
                    assert port, log.read_text()
                    port2 = None
                    deadline = time.monotonic() + 45
                    while time.monotonic() < deadline:
                        startup = log2.read_bytes()
                        match = re.search(rb'Listening on port ([0-9]+) with', startup)
                        if match:
                            port2 = int(match.group(1))
                            break
                        if process2.poll() is not None:
                            raise AssertionError(startup.decode(errors='replace'))
                        time.sleep(.025)
                    assert port2, log2.read_text()
                    # Imported source is retained by the loaded native program.
                    program.unlink()
                    program2.unlink()
                    shutil.rmtree(root / 'middleware')

                    def call(path, data=None, headers=None, target=None):
                        c = http.client.HTTPSConnection('localhost', target or port, timeout=5, context=client)
                        c.request('POST' if data is not None else 'GET', path,
                                  body=json.dumps(data) if data is not None else None, headers=headers or {})
                        response = c.getresponse()
                        code = response.status
                        response.read()
                        c.close()
                        return code

                    def probe(subject, tenant, resource, action, revision='policy-v1'):
                        return call('/probe', dict(subject=subject, tenant=tenant, resource=resource,
                                                   action=action, revision=revision))

                    # Expected results are hand-specified, not generated by the fixture evaluator.
                    matrix = [('alice', 'tenant-a', 'report', 'read', 204),
                              ('carol', 'tenant-a', 'report', 'read', 403),
                              ('unknown', 'tenant-a', 'report', 'read', 403),
                              ('alice', 'tenant-b', 'report', 'read', 403),
                              ('bob', 'tenant-b', 'report', 'read', 204),
                              ('dave', 'tenant-a', 'report', 'write', 204),
                              ('alice', 'tenant-a', 'report', 'write', 403),
                              ('alice', 'tenant-a', 'other', 'read', 403)]
                    for subject, tenant, resource, action, expected in matrix:
                        assert probe(subject, tenant, resource, action) == expected
                    with lock: before_invalid = len(state['requests'])
                    assert probe('', 'tenant-a', 'report', 'read') == 503
                    assert probe('x' * 257, 'tenant-a', 'report', 'read') == 503
                    assert probe('alice', 'tenant-a', 'report', 'x' * 65) == 503
                    assert call('/report', headers={'Authorization': 'Bearer wrong'}) == 401
                    with lock: assert len(state['requests']) == before_invalid
                    h2_input = dict(subject='alice', tenant='tenant-a', resource='report',
                                    action='read', revision='policy-v1')
                    assert h2_request(port, '/probe', [], body=json.dumps(h2_input).encode(),
                                      method='POST', tls_context=h2) == (204, b'')
                    assert call('/report', headers={'Authorization': 'Bearer local-secret',
                                                   'X-Consumer-ID': 'forged'}) == 204
                    with lock:
                        assert len(state['forwarded']) == 1
                        forwarded = state['forwarded'][0]
                        assert forwarded.get('Authorization') is None
                        assert forwarded.get('X-Consumer-ID') == 'alice'
                        assert all('Authorization' not in headers for _, headers, _ in state['requests'])
                        state['fault'] = 'hold'
                    entered.clear()
                    release.clear()
                    with ThreadPoolExecutor(max_workers=1) as executor:
                        old = executor.submit(call, '/report', None, {'Authorization': 'Bearer local-secret'})
                        assert entered.wait(5)
                        with lock:
                            assert state['requests'][-1][2]['revision'] == 'policy-v1'
                            state['revision'] = 'policy-v2'
                            state['fault'] = ''
                        release.set()
                        assert old.result(timeout=5) == 204
                    assert call('/report', headers={'Authorization': 'Bearer local-secret'}) == 503
                    assert call('/report', headers={'Authorization': 'Bearer local-secret'}, target=port2) == 403
                    assert h2_request(port, '/report', [('authorization', 'Bearer local-secret')], tls_context=h2)[0] == 503
                    assert h2_request(port2, '/report', [('authorization', 'Bearer local-secret')], tls_context=h2)[0] == 403
                    with lock:
                        assert state['requests'][-1][2]['revision'] == 'policy-v2'
                        assert len(state['forwarded']) == 2
                    assert probe('alice', 'tenant-a', 'report', 'read') == 503
                    assert probe('alice', 'tenant-a', 'report', 'read', 'policy-v2') == 403
                    assert probe('bob', 'tenant-b', 'report', 'read', 'policy-v2') == 204
                    with lock: state['revision'] = 'policy-v1'
                    for fault in ('wrong-subject', 'wrong-tenant', 'wrong-resource', 'wrong-action',
                                  'wrong-model', 'wrong-revision', 'missing-allow', 'wrong-allow',
                                  'malformed', 'duplicate', 'alias', 'truncated', 'http-error'):
                        with lock: state['fault'] = fault
                        assert probe('alice', 'tenant-a', 'report', 'read') == 503, fault
                        assert call('/report', headers={'Authorization': 'Bearer local-secret'}) == 503, fault
                        with lock: assert len(state['forwarded']) == 2
                    assert call('/untrusted') == 503
                    with lock: state['fault'] = 'hold'
                    entered.clear()
                    release.clear()
                    finished.clear()
                    assert call('/report', headers={'Authorization': 'Bearer local-secret'}) == 503
                    assert entered.is_set()
                    release.set()
                    assert finished.wait(5)
                    with lock: state['fault'] = 'hold'
                    entered.clear()
                    release.clear()
                    raw = client.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5),
                                             server_hostname='localhost')
                    raw.sendall(b'GET /report HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer local-secret\r\n\r\n')
                    assert entered.wait(5)
                    raw.close()
                    time.sleep(.2)  # Let the owning shard observe the disconnect.
                    with lock: state['fault'] = ''
                    release.set()
                    time.sleep(.2)
                    assert call('/report', headers={'Authorization': 'Bearer local-secret'}) == 204
                    time.sleep(1.2)  # A late cancelled result must not forward later.
                    with lock: assert len(state['forwarded']) == 3
                finally:
                    release.set()
                    for child in (process, process2):
                        child.terminate()
                    for child in (process, process2):
                        try: child.wait(5)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
    finally:
        for service in (policy, upstream):
            service.shutdown()
            service.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
