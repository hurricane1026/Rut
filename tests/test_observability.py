#!/usr/bin/env python3
"""Dual-backend E2E test for custom metrics (metric.inc/set/observe) and structured log.emit."""
import argparse
import http.client
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from test_cli_access_log_host import known_io_uring_environment_failure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    source_text = '''
route GET "/record" {
    metric.inc("orders_total")
    metric.inc("orders_total", 4)
    metric.set("queue_depth", -7)
    metric.observe("upstream_latency", 2500)
    log.emit("info", "order accepted")
    return 204
}

route POST "/record-json" {
    guard let fields = json.parse(req.body) else { return 400 }
    let ok = log.emit("warn", "audit event", fields)
    guard ok else { return 500 }
    return 204
}
'''

    with tempfile.TemporaryDirectory(prefix='rut-obs-') as tmp:
        root = Path(tmp)
        source, log = root / 'app.rut', root / 'server.log'
        source.write_text(source_text, encoding='utf-8')
        proc = None
        try:
            with log.open('wb') as stream:
                proc = subprocess.Popen(
                    [args.server, '0', str(source), '--shards', '1',
                     '--no-pin', '--drain', '0', '--metrics', '--backend', args.backend],
                    stdout=stream, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                m = re.search(r'Listening on port (\d+) with', text)
                if m:
                    port = int(m[1])
                    break
                if proc.poll() is not None:
                    if args.backend == 'io_uring' and known_io_uring_environment_failure(text):
                        return 77
                    raise AssertionError(text)
                time.sleep(0.025)
            else:
                raise AssertionError(log.read_text(errors='replace'))

            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                for _ in range(2):
                    conn.request('GET', '/record')
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 204, r.status

                conn.request('POST', '/record-json', body=b'{"user":"alice","retry":2}')
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                conn.request('GET', '/metrics')
                r = conn.getresponse()
                metrics_body = r.read().decode('utf-8')
                assert r.status == 200, (r.status, metrics_body)

                assert '# TYPE rut_custom_orders_total counter' in metrics_body, metrics_body
                assert 'rut_custom_orders_total 10\n' in metrics_body, metrics_body
                assert '# TYPE rut_custom_queue_depth gauge' in metrics_body, metrics_body
                assert 'rut_custom_queue_depth -7\n' in metrics_body, metrics_body
                assert '# TYPE rut_custom_upstream_latency histogram' in metrics_body, metrics_body
                assert 'rut_custom_upstream_latency_count 2\n' in metrics_body, metrics_body
                assert 'rut_custom_logs_emitted_total 3\n' in metrics_body, metrics_body
                assert 'rut_custom_logs_dropped_total 0\n' in metrics_body, metrics_body
            finally:
                conn.close()

            # Verify structured JSON log records written to stderr log
            log_text = log.read_text(errors='replace')
            parsed_logs = []
            for line in log_text.splitlines():
                if line.startswith('{"ts":'):
                    parsed_logs.append(json.loads(line))
            assert len(parsed_logs) == 3, (len(parsed_logs), parsed_logs)
            assert parsed_logs[0]['level'] == 'info' and parsed_logs[0]['msg'] == 'order accepted'
            assert parsed_logs[2]['level'] == 'warn' and parsed_logs[2]['msg'] == 'audit event'
            assert parsed_logs[2]['fields'] == {'user': 'alice', 'retry': 2}, parsed_logs[2]

            print(f'PASS: {args.backend} custom metric.inc/set/observe & structured log.emit')
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
