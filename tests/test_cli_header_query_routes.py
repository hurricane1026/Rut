#!/usr/bin/env python3
"""Generate a 512-pair route table and verify it against four real origins."""
from contextlib import closing
import http.client
import http.server
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        with self.server.lock:
            self.server.requests.append((self.path, self.headers.get('X-Tenant')))
        body = (self.server.label + ' ' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def request(conn, path, headers=()):
    conn.putrequest('GET', path)
    for name, value in headers:
        conn.putheader(name, value)
    conn.endheaders()
    response = conn.getresponse()
    return response.status, response.read()


def main():
    binary, backend = sys.argv[1:]
    origins = []
    threads = []
    for index in range(4):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        server.daemon_threads = True
        server.label = f'origin-{index}'
        server.lock = threading.Lock()
        server.requests = []
        origins.append(server)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        threads.append(thread)
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='rut-header-query-') as tmp:
            root = Path(tmp)
            rules = [[] for _ in origins]
            expected = {}
            for tenant_index in range(64):
                for channel_index in range(16):
                    if (tenant_index + channel_index) % 2:
                        continue
                    tenant = f'tenant{tenant_index:06d}'
                    channel = f'c{channel_index:07d}'
                    target = (tenant_index // 2 + channel_index // 2) % len(origins)
                    rules[target].append([tenant, channel])
                    expected[(tenant, channel)] = target
            with closing(socket.socket()) as reservation:
                reservation.bind(('127.0.0.1', 0))
                listen_port = reservation.getsockname()[1]
            config = {'listen': listen_port, 'targets': [
                {'host': '127.0.0.1', 'port': server.server_port, 'rules': rules[index]}
                for index, server in enumerate(origins)]}
            config_path = root / 'routes.json'
            source = root / 'gateway.rut'
            config_path.write_text(json.dumps(config))
            generator = ROOT / 'scripts/generate_header_query_routes.py'
            result = subprocess.run([sys.executable, str(generator), str(config_path), '-o', str(source)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            assert result.returncode == 0, result.stderr.decode(errors='replace')
            # Independent literal siblings exercise matching precedence around /dispatch.
            with source.open('a') as file:
                file.write('\nroute GET "/dispatch/sub" { return 204 }\n'
                           'route GET "/dispatchExtra" { return 204 }\n')
            log_path = root / 'gateway.log'
            with log_path.open('wb') as output:
                process = subprocess.Popen([binary, str(source), '--backend', backend, '--shards', '1',
                                            '--no-pin', '--drain', '0'], stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                text = log_path.read_text(errors='replace')
                match = re.search(r'Listening on port (\d+)', text)
                if match:
                    port = int(match[1])
                    break
                if process.poll() is not None:
                    if backend == 'io_uring' and 'io_uring is unavailable' in text:
                        return 77
                    raise AssertionError(text)
                time.sleep(.025)
            else:
                raise AssertionError(log_path.read_text(errors='replace'))
            with closing(http.client.HTTPConnection('127.0.0.1', port, timeout=10)) as client:
                for (tenant, channel), target in expected.items():
                    path = '/dispatch?channel=' + channel
                    code, body = request(client, path, [('X-Tenant', tenant)])
                    assert code == 200 and body == (origins[target].label + ' ' + path).encode(), (tenant, channel, code, body)
                # Case-insensitive field names but byte-sensitive values.
                tenant, channel = next(iter(expected))
                path = '/dispatch?channel=' + channel
                code, body = request(client, path, [('x-tEnAnT', tenant)])
                assert code == 200 and body == (origins[expected[(tenant, channel)]].label + ' ' + path).encode()
                before = [len(origin.requests) for origin in origins]
                invalid = [
                    ('/dispatch?channel=' + channel, []),
                    ('/dispatch?channel=' + channel, [('X-Tenant', '')]),
                    ('/dispatch?channel=' + channel, [('X-Tenant', tenant), ('X-Tenant', tenant)]),
                    ('/dispatch?channel=' + channel, [('X-Tenant', tenant), ('X-Tenant', 'other')]),
                    ('/dispatch?channel=' + channel, [('X-Tenant', tenant + ',other')]),
                    ('/dispatch?channel=' + channel, [('X-Tenant', 'x' * 13)]),
                    ('/dispatch', [('X-Tenant', tenant)]),
                    ('/dispatch?channel=', [('X-Tenant', tenant)]),
                    ('/dispatch?channel=' + channel + '&channel=' + channel, [('X-Tenant', tenant)]),
                    ('/dispatch?channel=' + channel + '&extra=1', [('X-Tenant', tenant)]),
                    ('/dispatch?channel=%63' + channel[1:], [('X-Tenant', tenant)]),
                    ('/dispatch?channel=' + 'x' * 9, [('X-Tenant', tenant)]),
                    ('/dispatch?channel=' + channel + '#x', [('X-Tenant', tenant)]),
                ]
                for target, headers in invalid:
                    code, body = request(client, target, headers)
                    assert code >= 400, (target, headers, code, body)
                for tenant_value, channel_value in ((tenant.upper(), channel), (tenant, 'c0000001'), (tenant, 'c0000016'), ('tenant999999', channel)):
                    code, body = request(client, '/dispatch?channel=' + channel_value, [('X-Tenant', tenant_value)])
                    assert code == 404, (tenant_value, channel_value, code, body)
                for sibling in ('/dispatch/sub', '/dispatchExtra'):
                    assert request(client, sibling)[0] == 204
                assert [len(origin.requests) for origin in origins] == before
            actual = sum(len(origin.requests) for origin in origins)
            assert actual == 513, actual
            return 0
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise
        for origin in origins:
            origin.shutdown()
            origin.server_close()
        for thread in threads:
            thread.join(timeout=5)


if __name__ == '__main__':
    raise SystemExit(main())
