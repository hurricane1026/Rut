#!/usr/bin/env python3
"""Dynamic fixed-TLS request rules and real downstream forwarding."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time

from auth_h2_fixture import request as h2_request
from test_cli_access_log_host import known_io_uring_environment_failure


class State:
    lock = threading.Lock()
    body = b'P:/never'
    status = 200
    delay = 0
    policy_requests = []
    upstream_requests = []

    @classmethod
    def configure(cls, body, status=200, delay=0):
        with cls.lock:
            cls.body, cls.status, cls.delay = body, status, delay


class Policy(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_GET(self):
        with State.lock:
            body, status, delay = State.body, State.status, State.delay
            State.policy_requests.append((self.path, dict(self.headers)))
        if delay:
            time.sleep(delay)
        try:
            if status == -1:
                self.connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nP:/bad')
                self.close_connection = True
                return
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
        except (OSError, ssl.SSLError):
            pass


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_GET(self):
        with State.lock:
            State.upstream_requests.append(self.path)
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'ok')


@contextlib.contextmanager
def gateway(args, policy, upstream):
    examples = Path(__file__).resolve().parent.parent / 'examples'
    with tempfile.TemporaryDirectory(prefix='rut-request-rules-') as directory:
        root = Path(directory)
        source = (examples / 'request-rules.rut').read_text()
        source = source.replace('import "middleware/request_rules.rut"',
                                'import "' + str(examples / 'middleware/request_rules.rut') + '"')
        source = source.replace('listen :8080\n', '')
        source = source.replace('127.0.0.1:9000', '127.0.0.1:' + str(upstream.server_port))
        program = root / 'main.rut'
        program.write_text(source)
        log = root / 'runtime.log'
        env = dict(os.environ, RULES_ENDPOINT=json.dumps(policy))
        command = [args.server, '0', str(program), '--backend', args.backend,
                   '--shards', '1', '--no-pin', '--drain', '0', '--opt', str(args.opt)]
        with log.open('wb') as output:
            process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                found = re.search(r'Listening on port (\d+) with', text)
                if found:
                    yield int(found[1])
                    return
                if process.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        raise SystemExit(77)
                    raise AssertionError(text)
                time.sleep(.025)
            raise AssertionError(log.read_text(errors='replace'))
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def request(port, protocol, path, headers):
    if protocol == 'h2':
        return h2_request(port, path, headers, method='GET')
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.putrequest('GET', path)
        for key, value in headers:
            conn.putheader(key, value)
        conn.endheaders()
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


def exercise(port, protocol):
    def check(policy, expected, path='/reports/test?x=1', headers=(), status=200, delay=0,
              call=True):
        State.configure(policy, status, delay)
        with State.lock:
            before_rules = len(State.policy_requests)
            before_upstream = len(State.upstream_requests)
        result, body = request(port, protocol, path, headers)
        assert result == expected, (protocol, policy[:80], result, expected)
        if expected == 200:
            assert body == b'ok', (result, body)
        with State.lock:
            assert len(State.policy_requests) == before_rules + int(call)
            assert len(State.upstream_requests) == before_upstream + int(expected == 200)
            if expected == 200:
                assert State.upstream_requests[-1] == path
            if call:
                got_path, got_headers = State.policy_requests[-1]
                assert got_path == '/rules'
                lower = {key.lower(): value for key, value in got_headers.items()}
                assert not ({'authorization', 'cookie', 'user-agent', 'referer', 'x-secret'} & lower.keys())
    check(b'P:/other\nU:bad\nR:https://evil/', 200,
          headers=[('User-Agent', 'Good'), ('Referer', 'https://safe/'),
                   ('Authorization', 'Bearer secret'), ('Cookie', 'session=secret'),
                   ('X-Secret', 'do-not-send')])
    check(b'P:/reports/test\nU:unused', 403)
    check(b'U:unused\nR:https://evil/', 403, headers=[('Referer', 'https://evil/a')])
    check(b'U:bad', 403, headers=[('User-Agent', 'a bad agent')])
    check(b'U:Bad', 200, headers=[('User-Agent', 'bad')])
    check(b'P:/reports/test?x=1', 200)
    check(b'P:/reports/%74est', 403, path='/reports/%74est?q=1')
    check(b'P:/reports/test', 200, path='/reports/%74est?q=1')
    check(b'U:unused\nP:/reports/test\nX:bad', 503)
    check(b'', 503)
    check(b'P:', 503)
    check(b'X:unknown', 503)
    check(b'P:/ok\n', 503)
    check(b'P:/ok\r', 503)
    check(b'U:bad\tword', 503)
    check(b'P:/ok\x00bad', 503)
    check(b'U:\x7fbad', 503)
    check(b'U:bad\xc2\x85word', 503)
    check(b'U:\xff', 503)
    check('U:caf\u00e9'.encode(), 200)
    check(b'P:' + b'x' * 4094, 200)
    check(b'P:' + b'x' * 4095, 503)
    check(b'\n'.join([b'U:unused'] * 63 + [b'P:/reports/test']), 403)
    check(b'\n'.join([b'P:/reports/test'] + [b'U:unused'] * 62 + [b'X:bad']), 503)
    check(b'\n'.join([b'U:unused'] * 64 + [b'P:/reports/test']), 503)
    check(b'P:/never', 503, status=500)
    check(b'ignored', 503, status=-1)
    check(b'P:/never', 503, delay=.6)
    check(b'P:/never', 400, headers=[('User-Agent', 'a'), ('user-agent', 'b')], call=False)
    check(b'P:/never', 400, headers=[('Referer', 'a'), ('referer', 'b')], call=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--opt', choices=(0, 2), type=int, required=True)
    args = parser.parse_args()
    upstream = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    policies = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Policy)
    cert = str(Path(args.testdata) / 'localhost_cert.pem')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, str(Path(args.testdata) / 'localhost_key.pem'))
    policies.socket = context.wrap_socket(policies.socket, server_side=True)
    for server in (upstream, policies):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    policy = dict(address='127.0.0.1', port=policies.server_port, serverName='localhost',
                  caFile=cert, path='/rules')
    try:
        with gateway(args, policy, upstream) as port:
            exercise(port, 'h1')
            exercise(port, 'h2')
    finally:
        for server in (upstream, policies):
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    main()
