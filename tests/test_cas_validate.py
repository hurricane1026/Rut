#!/usr/bin/env python3
"""CAS /validate form profile with an independent single-use ticket authority."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import threading
import time
from urllib.parse import parse_qsl

from auth_h2_fixture import request as http2
from test_mtls_consumers import registry_gateway

SERVICE = 'https://service.example.test/cas/callback'
PATH = '/cas/validate'


def exercise(args, root):
    cert = args.testdata / 'localhost_cert.pem'
    key = args.testdata / 'localhost_key.pem'
    other = args.testdata / 'mtls_second_cert.pem'
    args.client_ca = root / 'trust.pem'
    args.client_ca.write_bytes(cert.read_bytes() + b'\n' + other.read_bytes())
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    tickets, calls = {}, []
    lock = threading.Lock()
    entered = threading.Event()
    release = threading.Event()

    def enroll(ticket, service=SERVICE, lifetime=120):
        with lock:
            tickets[ticket] = (service, time.monotonic() + lifetime)

    class Authority(http.server.BaseHTTPRequestHandler):
        def log_message(self, *fields):
            pass

        def do_POST(self):
            data = self.rfile.read(int(self.headers['Content-Length']))
            fields = parse_qsl(data.decode('ascii'), keep_blank_values=True, strict_parsing=True)
            ticket = dict(fields).get('ticket')
            with lock:
                calls.append(ticket)
                record = tickets.pop(ticket, None)
            valid = (self.path == PATH and fields == [('service', SERVICE), ('ticket', ticket)]
                     and self.headers['Content-Type'] == 'application/x-www-form-urlencoded'
                     and 'Authorization' not in self.headers and 'X-User' not in self.headers
                     and record and record[0] == SERVICE and record[1] > time.monotonic())
            status = 200
            body = b'yes\nalice-9\n' if valid else b'no\n'
            if valid and ticket == 'ST-wait':
                entered.set()
                release.wait(4)
            elif valid and ticket == 'ST-late':
                time.sleep(1.4)
            elif valid and ticket == 'ST-negative':
                body = b'no\n\n'
            elif valid and ticket == 'ST-malformed':
                body += b'extra\n'
            elif valid and ticket == 'ST-empty':
                body = b'yes\n\n'
            elif valid and ticket == 'ST-missing-lf':
                body = b'yes\nalice'
            elif valid and ticket == 'ST-oversize':
                body = b'yes\n' + b'a' * 65 + b'\n'
            elif valid and ticket == 'ST-store-down':
                status = 503
            elif valid and ticket == 'ST-redirect':
                status = 302
            elif valid and ticket == 'ST-disconnect':
                return
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass

    upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Authority)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()

    @contextmanager
    def serve(server_name='localhost', service='service.example.test', mode='mtls'):
        policy = dict(address='127.0.0.1', port=upstream.server_port, serverName=server_name,
                      caFile=str(cert), path=PATH)
        env = dict(os.environ, CAS_VALIDATE_ENDPOINT=json.dumps(policy), CAS_CLIENT_PIN=pin,
                   CAS_SERVICE_HOST=service)
        source = root / 'login.rut'
        module = root / 'middleware/cas.rut'
        module.parent.mkdir(exist_ok=True)
        shutil.copy(args.source, source)
        shutil.copy(args.source.parent / 'middleware/cas.rut', module)
        with registry_gateway(args, source, env, mode, forbidden_log_values=(b'ST-',)) as port:
            module.unlink()
            yield port

    def client_context(identity, protocol):
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.load_cert_chain(identity, key)
        ctx.set_alpn_protocols([protocol])
        return ctx

    h1 = client_context(cert, 'http/1.1')
    h2 = client_context(cert, 'h2')
    foreign = client_context(other, 'http/1.1')

    def post(port, ticket, ctx=h1, abandon=False):
        headers = {'Authorization': 'ignored', 'X-User': 'ignored', 'X-Client-Pin': pin}
        if ctx is h2:
            return http2(port, PATH, list(headers.items()), ticket.encode(), method='POST',
                         tls_context=h2)
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=5)
        try:
            conn.request('POST', PATH, ticket, headers)
            if abandon:
                assert entered.wait(4)
                return
            res = conn.getresponse()
            if res.status == 200:
                assert res.getheader('Cache-Control') == 'no-store'
            return res.status, res.read()
        finally:
            conn.close()

    try:
        with serve() as port:
            assert post(port, 'ST-foreign', foreign)[0] == 403
            for ticket in ('', 'PT-proxy', 'ST-', 'ST-a&service=other', 'ST-b\n', 'ST-' + 'a' * 254):
                assert post(port, ticket)[0] == 401
            assert not calls
            enroll('ST-wrong', service='https://other.example.test/cas/callback')
            enroll('ST-expired', lifetime=-1)
            for ticket in ('ST-unknown', 'ST-wrong', 'ST-expired'):
                assert post(port, ticket)[0] == 401
            enroll('ST-negative')
            assert post(port, 'ST-negative')[0] == 401
            boundary = 'ST-' + 'a' * 253
            enroll(boundary)
            assert post(port, boundary) == (200, b'alice-9')
            enroll('ST-valid')
            assert post(port, 'ST-valid') == (200, b'alice-9')
            assert post(port, 'ST-valid', h2)[0] == 401
            enroll('ST-race')
            with ThreadPoolExecutor(max_workers=2) as workers:
                attempts = [workers.submit(post, port, 'ST-race', ctx) for ctx in (h1, h2)]
                assert sorted(job.result()[0] for job in attempts) == [200, 401]
            for name in ('empty', 'malformed', 'oversize', 'missing-lf', 'store-down',
                         'redirect', 'disconnect', 'late'):
                ticket = 'ST-' + name
                enroll(ticket)
                assert post(port, ticket)[0] == 503, name
                assert calls.count(ticket) == 1
                assert post(port, ticket)[0] == 401
            enroll('ST-wait')
            post(port, 'ST-wait', abandon=True)
            release.set()
            assert post(port, 'ST-wait')[0] == 401
            with lock:
                assert calls.count('ST-wait') == 2
            enroll('ST-recovered')
            assert post(port, 'ST-recovered', h2) == (200, b'alice-9')
        count = len(calls)
        with serve(server_name='wrong.example.test') as port:
            assert post(port, 'ST-wrong-name')[0] == 503
        with serve(service='invalid&service=other') as port:
            assert post(port, 'ST-config')[0] == 503
        with serve(mode='server-tls') as port:
            assert post(port, 'ST-no-client-cert')[0] == 403
        assert len(calls) == count
    finally:
        release.set()
        upstream.shutdown()
        upstream.server_close()
        thread.join()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    with tempfile.TemporaryDirectory(prefix='rut-cas-') as directory:
        exercise(parser.parse_args(), Path(directory))
    print('PASS: CAS ticket validation, single use, cancellation and TLS bindings')
