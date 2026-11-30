#!/usr/bin/env python3
"""Exercise bounded live DNS refresh using two loopback origin addresses."""
import argparse
import http.client
import http.server
from pathlib import Path
import re
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

from test_upstream_dns_snapshot import Tcp, Udp


class State:
    mode = 'alias'
    queries = 0
    tcp_queries = 0
    zero_answered = threading.Event()

    def answer(self, data, tcp=False):
        self.queries += 1
        end = 12
        labels = []
        while data[end]:
            length = data[end]
            labels.append(data[end + 1:end + 1 + length].decode())
            end += 1 + length
        end += 5
        question = data[12:end]
        if self.mode == 'alias' and '.'.join(labels) == 'service.test':
            target = b'\x05alias\x04test\x00'
            record = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 1, len(target)) + target
            return data[:2] + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0) + question + record
        if self.mode == 'timeout':
            return None
        if self.mode == 'missing':
            return data[:2] + struct.pack('!HHHHH', 0x8183, 1, 0, 0, 0) + question
        if self.mode == 'zero':
            self.zero_answered.set()
        ips = (list(range(1, 10)) if self.mode == 'overflow' else
               [2, 1] if self.mode == 'reorder' else
               [3] if self.mode == 'dead' else
               [1, 3] if self.mode == 'retry' else
               [1, 2] if self.mode == 'multi' else [2 if self.mode == 'two' else 1])
        records = b''.join(b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 1, 4) +
                           (bytes(4) if self.mode == 'zero' else bytes([127, 0, 0, i])) for i in ips)
        return data[:2] + struct.pack('!HHHHH', 0x8180, 1, len(ips), 0, 0) + question + records


class CountingServer(http.server.ThreadingHTTPServer):
    accepted = 0

    def get_request(self):
        request = super().get_request()
        self.accepted += 1
        return request


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    slow_started = threading.Event()

    def do_GET(self):
        if self.path == '/slow':
            self.slow_started.set()
            time.sleep(2)
        body = self.server.server_address[0].encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True)
    args = parser.parse_args()
    state = State()
    tcp = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Tcp)
    udp = socketserver.ThreadingUDPServer(('127.0.0.1', tcp.server_address[1]), Udp)
    tcp.daemon_threads = udp.daemon_threads = True
    tcp.state = udp.state = state
    origins = [CountingServer(('127.0.0.1', 0), Origin)]
    origins.append(CountingServer(('127.0.0.2', origins[0].server_port), Origin))
    for server in [tcp, udp, *origins]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='rut-live-dns-') as directory:
            root = Path(directory)
            source = root / 'gateway.rut'
            source.write_text(f'upstream api {{ host: "service.test" port: {origins[0].server_port} }}\n'
                              f'upstream single {{ host: "service.test" port: {origins[0].server_port} connect_attempts: 1 }}\n'
                              'route GET "/" { return forward(api, load_balance: .roundRobin) }\n'
                              'route GET "/hash" { return forward(api, load_balance: .consistentHash, '
                              'hash_key: req.header("X-Key").or("fixed"), hash_seed: "0123456789abcdef0123456789abcdef") }\n'
                              'route GET "/invalid" { return forward(api, load_balance: .consistentHash, '
                              'hash_key: req.header("X-Key").or(""), hash_seed: "0123456789abcdef0123456789abcdef") }\n'
                              'route GET "/single" { return forward(single, load_balance: .roundRobin) }\n'
                              'route GET "/least" { return forward(api, load_balance: .leastRequests) }\n'
                              'route GET "/connect" { let ev = wait(upstream(api).connect()) '
                              'if ev.ok { return 204 } else { return 502 } }\n')
            for value in ('-1', '3601', 'bad'):
                invalid = subprocess.run([args.server, '--upstream-dns-stale-ttl', value],
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
                assert invalid.returncode != 0 and b'upstream-dns-stale-ttl' in invalid.stdout
            for invalid_mode in ('overflow', 'zero'):
                state.mode = invalid_mode
                rejected = subprocess.run([args.server, '0', str(source), '--backend', args.backend,
                                           '--upstream-dns-resolver', f'127.0.0.1:{tcp.server_address[1]}',
                                           '--upstream-dns-stale-ttl', '2', '--shards', '2'],
                                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
                assert rejected.returncode != 0 and (b'cannot resolve upstream DNS' in rejected.stdout or b'IPv4 addresses' in rejected.stdout), rejected.stdout
            state.mode = 'alias'
            log = root / 'log'
            with log.open('wb') as output:
                proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                         '--upstream-dns-resolver', f'127.0.0.1:{tcp.server_address[1]}',
                                         '--upstream-dns-stale-ttl', '2', '--no-pin', '--shards', '2',
                                         '--drain', '0'], stdout=output, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 60
                match = None
                while time.monotonic() < end:
                    text = log.read_text(errors='replace')
                    match = re.search(r'Listening on port (\d+)', text)
                    if match or proc.poll() is not None:
                        break
                    time.sleep(.05)
                if args.backend == 'io_uring' and 'io_uring is unavailable' in text:
                    return 77
                assert match, text
                port = int(match[1])

                def request(path='/', headers=None):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                    conn.request('GET', path, headers=headers or {})
                    response = conn.getresponse()
                    result = response.status, response.read()
                    conn.close()
                    return result

                def wait_for(expected, timeout=7):
                    end = time.monotonic() + timeout
                    while time.monotonic() < end:
                        result = request()
                        if result == expected:
                            return
                        time.sleep(.1)
                    raise AssertionError((expected, result, log.read_text(errors='replace')))

                wait_for((200, b'127.0.0.1'))
                accepted = sum(server.accepted for server in origins)
                assert request('/connect')[0] == 503
                time.sleep(.2)
                assert sum(server.accepted for server in origins) == accepted
                old = []
                worker = threading.Thread(target=lambda: old.append(request('/slow')))
                worker.start()
                assert Origin.slow_started.wait(5)
                state.mode = 'two'
                wait_for((200, b'127.0.0.2'))
                worker.join(5)
                assert old == [(200, b'127.0.0.1')], old
                for _ in range(8):
                    assert request() == (200, b'127.0.0.2')
                state.mode = 'multi'
                end = time.monotonic() + 8
                seen = set()
                while time.monotonic() < end and len(seen) < 2:
                    status, body = request()
                    assert status == 200
                    seen.add(body)
                    time.sleep(.05)
                assert seen == {b'127.0.0.1', b'127.0.0.2'}, seen
                assert request('/invalid')[0] == 400
                sticky = [request('/hash') for _ in range(3)]
                assert all(x == sticky[0] and x[0] == 200 for x in sticky), sticky
                assert request('/least')[0] == 503
                state.mode = 'reorder'
                time.sleep(1.5)
                assert request('/hash') == sticky[0]
                seen = {request()[1] for _ in range(20)}
                assert seen == {b'127.0.0.1', b'127.0.0.2'}, seen
                state.mode = 'dead'
                time.sleep(1.5)
                accepted = sum(server.accepted for server in origins)
                try:
                    status, _ = request()
                    assert status != 200
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.2)
                assert sum(server.accepted for server in origins) == accepted
                state.mode = 'multi'
                wait_for((200, b'127.0.0.1'))
                state.mode = 'overflow'
                time.sleep(1.5)
                assert request()[0] == 200
                end = time.monotonic() + 4
                while time.monotonic() < end and request()[0] != 503:
                    time.sleep(.1)
                assert request()[0] == 503
                state.mode = 'one'
                wait_for((200, b'127.0.0.1'))
                assert request('/least') == (200, b'127.0.0.1')
                state.zero_answered.clear()
                state.mode = 'zero'
                assert state.zero_answered.wait(3)  # refresh has received 0.0.0.0
                assert request() == (200, b'127.0.0.1')
                end = time.monotonic() + 3
                while time.monotonic() < end:
                    status, _ = request()
                    if status == 503:
                        break
                    time.sleep(.1)
                assert status == 503
                state.mode = 'one'
                wait_for((200, b'127.0.0.1'))
                state.mode = 'timeout'
                changed = time.monotonic()
                while time.monotonic() - changed < 5:
                    status, _ = request()
                    if status == 503:
                        break
                    time.sleep(.1)
                assert status == 503 and time.monotonic() - changed < 5
                state.mode = 'two'
                wait_for((200, b'127.0.0.2'), timeout=10)
            finally:
                proc.terminate()
                proc.wait(timeout=10)

            # A multi-address startup must not fall back to the static startup set.
            state.mode = 'multi'
            multi_log = root / 'multi.log'
            with multi_log.open('wb') as output:
                proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                         '--upstream-dns-resolver', f'127.0.0.1:{tcp.server_address[1]}',
                                         '--upstream-dns-stale-ttl', '2', '--no-pin', '--shards', '2',
                                         '--drain', '0'], stdout=output, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 60
                match = None
                while time.monotonic() < end:
                    text = multi_log.read_text(errors='replace')
                    match = re.search(r'Listening on port (\d+)', text)
                    if match or proc.poll() is not None:
                        break
                    time.sleep(.05)
                assert match, text
                port = int(match[1])
                assert request()[0] == 200
                state.mode = 'retry'
                end = time.monotonic() + 8
                observed = False
                while time.monotonic() < end:
                    if request('/single')[0] == 502:
                        observed = True
                        break
                    time.sleep(.05)
                assert observed
                # The dead address alternates with .1. Two attempts must recover;
                # the single-attempt route exposes the refused address instead.
                assert all(request() == (200, b'127.0.0.1') for _ in range(12))
                assert all(request('/hash', {'X-Key': str(i)}) == (200, b'127.0.0.1')
                           for i in range(40))
                statuses = [request('/single')[0] for _ in range(20)]
                assert 200 in statuses and 502 in statuses, statuses
                state.mode = 'dead'
                time.sleep(1.5)
                accepted = sum(server.accepted for server in origins)
                try:
                    status, _ = request()
                    assert status != 200
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.2)
                assert sum(server.accepted for server in origins) == accepted
            finally:
                proc.terminate()
                proc.wait(timeout=10)

            # With zero grace, a failed refresh cannot serve beyond the last TTL.
            state.mode = 'one'
            zero_log = root / 'zero.log'
            with zero_log.open('wb') as output:
                proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend,
                                         '--upstream-dns-resolver', f'127.0.0.1:{tcp.server_address[1]}',
                                         '--upstream-dns-stale-ttl', '0', '--no-pin', '--shards', '2',
                                         '--drain', '0'], stdout=output, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 60
                match = None
                while time.monotonic() < end:
                    text = zero_log.read_text(errors='replace')
                    match = re.search(r'Listening on port (\d+)', text)
                    if match or proc.poll() is not None:
                        break
                    time.sleep(.05)
                assert match, text
                port = int(match[1])
                wait_for((200, b'127.0.0.1'))
                state.mode = 'timeout'
                changed = time.monotonic()
                while time.monotonic() - changed < 2.5:
                    status, _ = request()
                    if status == 503:
                        break
                    time.sleep(.05)
                assert status == 503 and time.monotonic() - changed < 2.5
                time.sleep(.3)
                assert request()[0] == 503
                state.mode = 'two'
                wait_for((200, b'127.0.0.2'), timeout=10)
            finally:
                proc.terminate()
                proc.wait(timeout=10)
    finally:
        for server in [tcp, udp, *origins]:
            server.shutdown()
            server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
