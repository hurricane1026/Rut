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


def start_server(server_bin, backend, source_text, tmp_dir):
    root = Path(tmp_dir)
    source, log = root / 'app.rut', root / 'server.log'
    source.write_text(source_text, encoding='utf-8')
    stream = log.open('wb')
    proc = subprocess.Popen(
        [server_bin, '0', str(source), '--shards', '1',
         '--no-pin', '--drain', '0', '--metrics', '--backend', backend],
        stdout=stream, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        text = log.read_text(errors='replace')
        m = re.search(r'Listening on port (\d+) with', text)
        if m:
            return proc, stream, log, int(m[1])
        if proc.poll() is not None:
            stream.close()
            if backend == 'io_uring' and known_io_uring_environment_failure(text):
                return None, None, log, 77
            raise AssertionError(text)
        time.sleep(0.025)
    proc.terminate()
    proc.wait(timeout=10)
    stream.close()
    raise AssertionError(log.read_text(errors='replace'))


def run_core_observability(server_bin, backend):
    source_text = '''
timer bg_tick, after: 20ms, shard: 0 {
    let m_ok = metric.inc("timer_ticks_total")
    let l_ok = log.emit("info", "timer tick fired")
    guard m_ok && l_ok else { return 500 }
    return 204
}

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

route GET "/guarded" {
    guard let tok = req.header("x-allow") else { return 403 }
    metric.inc("guarded_allowed_total")
    log.emit("info", "guarded passed")
    return 204
}

route GET "/wide-int" {
    let big: int = 18446744073709551616
    let neg_big: int = -18446744073709551616
    let ok_small: int = 42
    let r1 = metric.inc("wide_counter", big)
    let r2 = metric.set("wide_gauge", big)
    let r3 = metric.set("wide_gauge", neg_big)
    let r4 = metric.observe("wide_hist", big)
    guard !r1 && !r2 && !r3 && !r4 else { return 500 }
    let r5 = metric.inc("wide_counter", ok_small)
    let r6 = metric.set("wide_gauge", ok_small)
    guard r5 && r6 else { return 500 }
    return 204
}

route GET "/wait-metric" {
    let ok = metric.inc("wait_hits_total")
    wait(1ms)
    guard ok else { return 500 }
    return 204
}
'''

    with tempfile.TemporaryDirectory(prefix='rut-obs-') as tmp:
        proc, stream, log, port = start_server(server_bin, backend, source_text, tmp)
        if proc is None:
            return port
        try:
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                for _ in range(2):
                    conn.request('GET', '/record')
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 204, r.status

                # Rejecting guard must NOT execute subsequent metric.inc or log.emit.
                conn.request('GET', '/guarded')
                r = conn.getresponse()
                r.read()
                assert r.status == 403, r.status

                conn.request('GET', '/metrics')
                r = conn.getresponse()
                pre_metrics = r.read().decode('utf-8')
                assert r.status == 200, (r.status, pre_metrics)
                assert 'guarded_allowed_total' not in pre_metrics, pre_metrics

                # Passing guard executes both.
                conn.request('GET', '/guarded', headers={'x-allow': 'yes'})
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                # Wide i128 values: out-of-range fails closed, in-range succeeds.
                conn.request('GET', '/wide-int')
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                # Observability result persisted across ordinary wait(1ms).
                conn.request('GET', '/wait-metric')
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                # Compact JSON & pretty-printed multi-line JSON fields.
                conn.request('POST', '/record-json', body=b'{"user":"alice","retry":2}')
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                pretty_json = b'{\n  "user": "bob",\n  "nested": {\n    "ok": true\n  }\n}\n'
                conn.request('POST', '/record-json', body=pretty_json)
                r = conn.getresponse()
                r.read()
                assert r.status == 204, r.status

                # Wait briefly for the 20ms one-shot timer to fire.
                deadline = time.monotonic() + 5.0
                metrics_body = ''
                while time.monotonic() < deadline:
                    conn.request('GET', '/metrics')
                    r = conn.getresponse()
                    metrics_body = r.read().decode('utf-8')
                    assert r.status == 200, (r.status, metrics_body)
                    if 'rut_custom_timer_ticks_total 1\n' in metrics_body:
                        break
                    time.sleep(0.05)

                assert '# TYPE rut_custom_orders_total counter' in metrics_body, metrics_body
                assert 'rut_custom_orders_total 10\n' in metrics_body, metrics_body
                assert '# TYPE rut_custom_queue_depth gauge' in metrics_body, metrics_body
                assert 'rut_custom_queue_depth -7\n' in metrics_body, metrics_body
                assert '# TYPE rut_custom_upstream_latency histogram' in metrics_body, metrics_body
                assert 'rut_custom_upstream_latency_count 2\n' in metrics_body, metrics_body
                assert 'rut_custom_guarded_allowed_total 1\n' in metrics_body, metrics_body
                assert 'rut_custom_wide_counter 42\n' in metrics_body, metrics_body
                assert 'rut_custom_wide_gauge 42\n' in metrics_body, metrics_body
                assert 'rut_custom_wide_hist' not in metrics_body, metrics_body
                assert 'rut_custom_wait_hits_total 1\n' in metrics_body, metrics_body
                assert 'rut_custom_timer_ticks_total 1\n' in metrics_body, metrics_body
                # 2 (/record) + 1 (/guarded pass) + 2 (/record-json) + 1 (timer) = 6
                assert 'rut_custom_logs_emitted_total 6\n' in metrics_body, metrics_body
                assert 'rut_custom_logs_dropped_total 0\n' in metrics_body, metrics_body
            finally:
                conn.close()

            # Verify every structured log record is a single valid JSON line
            # (wait briefly for the async background flusher to drain all 6).
            log_deadline = time.monotonic() + 3.0
            parsed_logs = []
            while time.monotonic() < log_deadline:
                log_text = log.read_text(errors='replace')
                parsed_logs = [
                    json.loads(line)
                    for line in log_text.splitlines()
                    if line.startswith('{"ts":')
                ]
                if len(parsed_logs) >= 6:
                    break
                time.sleep(0.025)
            assert len(parsed_logs) == 6, (len(parsed_logs), parsed_logs)
            msgs = [rec['msg'] for rec in parsed_logs]
            assert msgs.count('order accepted') == 2, msgs
            assert msgs.count('guarded passed') == 1, msgs
            assert msgs.count('timer tick fired') == 1, msgs
            audit_fields = [rec['fields'] for rec in parsed_logs if rec['msg'] == 'audit event']
            assert {'user': 'alice', 'retry': 2} in audit_fields, audit_fields
            assert {'user': 'bob', 'nested': {'ok': True}} in audit_fields, audit_fields
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            stream.close()
    return 0


def run_large_scrape_test(server_bin, backend):
    # Register 32 distinct histograms (> 16 KiB Prometheus exposition) across
    # 4 routes of 8 observations each and verify GET /metrics responds 200 OK
    # with the complete un-truncated scrape body.
    routes = []
    for chunk in range(4):
        hist_stmts = '\n'.join(
            f'    metric.observe("hist_series_{chunk * 8 + j:02d}_lat", {100 + chunk * 8 + j})'
            for j in range(8)
        )
        routes.append(f'route GET "/fill-{chunk}" {{\n{hist_stmts}\n    return 204\n}}')
    source_text = '\n\n'.join(routes) + '\n'
    with tempfile.TemporaryDirectory(prefix='rut-obs-large-') as tmp:
        proc, stream, log, port = start_server(server_bin, backend, source_text, tmp)
        if proc is None:
            return port
        try:
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                for chunk in range(4):
                    conn.request('GET', f'/fill-{chunk}')
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 204, (chunk, r.status)

                conn.request('GET', '/metrics')
                r = conn.getresponse()
                body = r.read().decode('utf-8')
                assert r.status == 200, (r.status, len(body))
                assert len(body) > 16384, len(body)
                for i in range(32):
                    expected = f'rut_custom_hist_series_{i:02d}_lat_count 1\n'
                    assert expected in body, f'missing {expected} (len={len(body)})'
            finally:
                conn.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            stream.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    rc = run_core_observability(args.server, args.backend)
    if rc != 0:
        return rc
    rc = run_large_scrape_test(args.server, args.backend)
    if rc != 0:
        return rc
    print(f'PASS: {args.backend} custom metric.inc/set/observe, guard ordering, wide Int, timers, compact logs & >16KiB scrape')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
