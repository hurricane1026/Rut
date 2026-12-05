#!/usr/bin/env python3
"""Verify timer scheduling and handle operations in a native two-shard server."""
import http.client
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def main():
    binary, backend = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="rut-once-") as temporary:
        path = Path(temporary)
        source = path / "server.rut"
        source.write_text(
            'listen 127.0.0.1:0\n'
            'variant Plan { delay(i32), none }\n'
            'timer once, after: 250ms, shard: 1 { return 204 }\n'
            'timer repeat, every: 20ms, shard: 1 { repeat.cancel() return 204 }\n'
            'timer callback { return 204 }\n'
            'timer recurring { let next = recurring.schedule(after: 100ms) return 204 }\n'
            'route GET "/" { return 204 }\n'
            'route POST "/dynamic" { let h = callback.schedule(after: 4s) '
            'let ok = h.reschedule(after: 30ms) '
            'if ok { return 204 } else { return 503 } }\n'
            'route POST "/cancel" { let h = callback.schedule(after: 100ms) '
            'let first = h.cancel() let second = h.cancel() '
            'if first && !second { return 204 } else { return 503 } }\n'
            'route POST "/zero" { let h = callback.schedule(after: 100ms) '
            'let changed = h.reschedule(after: 0) let cancelled = h.cancel() '
            'if !changed && cancelled { return 204 } else { return 503 } }\n'
            'route POST "/bare" { let h = callback.schedule(after: 100ms) '
            'h.reschedule(after: 50ms) h.cancel() return 204 }\n'
            'route POST "/invalid" { let h = callback.schedule(after: -1) '
            'let cancelled = h.cancel() '
            'if !h.scheduled && h.error == "invalid_delay" && !cancelled '
            '{ return 204 } else { return 503 } }\n'
            'route POST "/guarded" { '
            'guard req.header("X-Allow") == "yes" else { return 403 } '
            'let h = callback.schedule(after: 100ms) guard h.scheduled else { return 503 } '
            'let reason = h.error h.cancel() '
            'if reason == "" { return 204 } else { return 503 } }\n'
            'route POST "/branch" { if req.header("X-Allow") == "yes" { '
            'let h = callback.schedule(after: 100ms) guard h.scheduled else { return 503 } '
            'h.reschedule(after: 50ms) h.cancel() return 204 } else { return 403 } }\n'
            'route POST "/between" { let h = callback.schedule(after: 100ms) '
            'guard req.header("X-Allow") == "yes" else { return 403 } '
            'h.cancel() return 204 }\n'
            'route POST "/guard_else" { '
            'guard req.header("X-Allow") == "yes" else { '
            'let h = callback.schedule(after: 100ms) let reason = h.error '
            'h.cancel() if reason == "" { return 403 } else { return 503 } } return 204 }\n'
            'route POST "/match" { match req.header("X-Allow").or("") { '
            '"yes" => { let h = callback.schedule(after: 100ms) '
            'guard h.scheduled else { return 503 } h.cancel() return 204 } '
            '_ => return 403 } }\n'
            'route POST "/guard_else_fire" { '
            'guard req.header("X-Allow") == "yes" else { '
            'let h = callback.schedule(after: 100ms) return 403 } return 204 }\n'
            'route POST "/wait_cancel" { let delay = 200 let wide = 4294967296 '
            'let negative = -123 let h = callback.schedule(after: delay) '
            'wait(10) let changed = h.reschedule(after: 100) '
            'wait(10) guard wide == 4294967296 && negative == -123 else { return 503 } '
            'wait(10) let cancelled = h.cancel() wait(10) '
            'if changed && cancelled && h.scheduled && h.error == "" '
            '{ return 204 } else { return 503 } }\n'
            'route POST "/wait_after" { wait(10) let delay = 100 '
            'let h = callback.schedule(after: delay) guard h.scheduled else { return 503 } '
            'wait(10) let cancelled = h.cancel() '
            'if cancelled { return 204 } else { return 503 } }\n'
            'route POST "/wait_invalid" { let h = callback.schedule(after: -1) '
            'wait(10) if !h.scheduled && h.error == "invalid_delay" '
            '{ return 204 } else { return 503 } }\n'
            'route POST "/wait_expired" { let h = callback.schedule(after: 20ms) '
            'wait(100) let cancelled = h.cancel() '
            'if cancelled { return 503 } else { return 204 } }\n'
            'route POST "/wait_branch" { wait(10) '
            'if req.header("X-Allow") == "yes" { let h = callback.schedule(after: 100ms) '
            'guard h.scheduled else { return 503 } h.cancel() return 204 } else { return 403 } }\n'
            'route POST "/wait_event" { let h = callback.schedule(after: 200ms) '
            'let ev = wait(downstream.send()) '
            'guard ev.ok else { return 503 } let cancelled = h.cancel() '
            'if cancelled { return 204 } else { return 503 } }\n'
            'route POST "/loop_cancel" { for n in [1, 2, 3] { '
            'let h = callback.schedule(after: n * 100) guard h.scheduled else { return 503 } '
            'let changed = h.reschedule(after: 200) let cancelled = h.cancel() '
            'guard changed && cancelled else { return 503 } } return 204 }\n'
            'route POST "/loop_control" { for n in [1, 2, 3, 4] { '
            'guard n != 2 else { continue } let h = callback.schedule(after: 100) '
            'let cancelled = h.cancel() guard cancelled && n < 3 else { break } } return 204 }\n'
            'route POST "/loop_outer" { let h = callback.schedule(after: 200) '
            'for n in [1, 2, 3] { let ok = h.reschedule(after: n * 100) '
            'guard ok else { return 503 } } let cancelled = h.cancel() '
            'if cancelled { return 204 } else { return 503 } }\n'
            'route POST "/loop_nested" { for n in [1, 2] { for m in [1, 2] { '
            'let h = callback.schedule(after: n * m * 100) guard h.scheduled else { return 503 } '
            'let ok = h.cancel() guard ok else { return 503 } } } return 204 }\n'
            'route POST "/loop_fail" { for n in [1, 2, 3] { '
            'guard n != 2 || req.header("X-Allow") == "yes" else { '
            'let h = callback.schedule(after: n * 100) let alias = h let ok = alias.cancel() '
            'if ok && h.scheduled && alias.scheduled { return 204 } else { return 503 } } '
            '} return 204 }\n'
            'route POST "/loop_fail_skip" { for n in [1, 2, 3] { '
            'guard n > 0 else { let h = callback.schedule(after: 100) return 500 } '
            '} return 204 }\n'
            'route POST "/loop_fail_nested" { for n in [1, 2] { for m in [1, 2] { '
            'guard n * m != 4 else { let h = callback.schedule(after: n * m * 100) '
            'h.reschedule(after: 100) h.cancel() return 204 } } } return 500 }\n'
            'route POST "/loop_fail_outer" { let h = callback.schedule(after: 1000) '
            'for n in [1, 2] { guard n != 2 else { '
            'let changed = h.reschedule(after: n * 100) let cancelled = h.cancel() '
            'if changed && cancelled { return 204 } else { return 503 } } } return 500 }\n'
            'route POST "/loop_if" { for n in [1, 2] { '
            'if req.header("X-Allow") == "yes" { let h = callback.schedule(after: n * 100) '
            'let alias = h let ok = alias.cancel() '
            'if ok && h.scheduled && alias.scheduled { return 204 } else { return 503 } '
            '} else { let h = callback.schedule(after: 100) '
            'let ok = h.cancel() if ok { return 403 } else { return 503 } } } return 500 }\n'
            'route POST "/loop_if_continue" { for n in [0, 1, 2, 3] { '
            'guard n > 0 else { continue } '
            'if n == 2 { let h = callback.schedule(after: n * 100) h.cancel() return 204 } '
            'else { continue } } return 500 }\n'
            'route POST "/loop_if_break" { for n in [0, 1, 2] { '
            'guard n > 0 else { continue } '
            'if req.header("X-Allow") == "yes" { break } '
            'else { let h = callback.schedule(after: n * 100) h.cancel() return 403 } '
            '} return 204 }\n'
            'route POST "/loop_if_nested" { for n in [1, 2] { for m in [1, 2] { '
            'if n * m == 4 { let h = callback.schedule(after: n * m * 100) '
            'h.reschedule(after: 100) h.cancel() return 204 } else { continue } } } return 500 }\n'
            'route POST "/loop_match" { for n in [1, 2] { '
            'match req.header("X-Allow").or("") { '
            '"yes" if false => { let h = callback.schedule(after: 100) return 500 } '
            '"yes" => { let delay = n * 100 guard delay > 0 else { return 500 } '
            'let h = callback.schedule(after: delay) let alias = h let ok = alias.cancel() '
            'if ok && h.scheduled && alias.scheduled { return 204 } else { return 503 } } '
            '_ => { let h = callback.schedule(after: 100) let ok = h.cancel() '
            'if ok { return 403 } else { return 503 } } } } return 500 }\n'
            'route POST "/loop_match_guard" { for n in [1, 2] { match n { '
            '1 => { guard req.header("X-Allow") == "yes" else { return 403 } '
            'let h = callback.schedule(after: n * 100) h.cancel() return 204 } '
            '_ => return 500 } } return 500 }\n'
            'route POST "/loop_match_outer" { let h = callback.schedule(after: 1000) '
            'for n in [1, 2] { for m in [1, 2] { match n * m { '
            '1 => { h.reschedule(after: n * m * 100) h.cancel() return 204 } '
            '_ => return 500 } } } return 500 }\n'
            'route POST "/loop_match_payload" { let plan = Plan.delay(100) '
            'for n in [1, 2] { match plan { '
            '.delay(ms) => { let h = callback.schedule(after: ms + n) let ok = h.cancel() '
            'if ok { return 204 } else { return 503 } } _ => return 500 } } return 500 }\n'
            'route POST "/loop_body_guard" { for n in [1, 2] { match n { '
            '1 => { let h = callback.schedule(after: n * 100) guard h.scheduled else { return 503 } '
            'let ok = h.cancel() guard ok else { return 502 } return 204 } '
            '_ => return 500 } } return 500 }\n'
            'route POST "/loop_body_guard_invalid" { for n in [1] { if n == 1 { '
            'let h = callback.schedule(after: -1) guard h.scheduled else { return 422 } '
            'h.cancel() return 500 } else { return 500 } } return 500 }\n'
            'route POST "/loop_body_guard_fail" { for n in [1, 2] { '
            'guard n != 2 else { let h = callback.schedule(after: 100) '
            'guard h.scheduled else { return 503 } let ok = h.cancel() '
            'guard ok else { return 502 } return 204 } } return 500 }\n'
            'route POST "/loop_guard_fire" { for n in [1, 2] { match n { '
            '1 => { let h = callback.schedule(after: 100) guard n == 2 else { return 403 } '
            'h.cancel() return 500 } _ => return 500 } } return 500 }\n'
            'route POST "/loop_effect_control" { for n in [1, 2, 3] { '
            'if n == 2 { let h = callback.schedule(after: n * 100) guard h.scheduled else { return 503 } '
            'h.cancel() break } else { let h = callback.schedule(after: n * 100) h.cancel() continue } '
            '} return 204 }\n'
            'route POST "/loop_effect_nested" { for a in [1, 2] { for b in [1, 2] { '
            'if b == 1 { let h = callback.schedule(after: a * 100 + b) h.cancel() break } '
            'else { let h = callback.schedule(after: a * 100 + b) h.cancel() continue } } } return 204 }\n'
            'route POST "/loop_effect_outer" { let h = callback.schedule(after: 1000) '
            'for n in [1, 2, 3] { if n == 1 { let ok = h.reschedule(after: n * 100) '
            'guard ok else { return 503 } continue } else { h.cancel() break } } return 204 }\n'
            'route POST "/loop_match_effect_control" { for n in [1, 2, 3] { match n { '
            '2 => { let h = callback.schedule(after: n * 100) guard h.scheduled else { return 503 } '
            'h.cancel() break } _ => { let h = callback.schedule(after: n * 100) h.cancel() continue } '
            '} } return 204 }\n'
            'route POST "/loop_match_effect_nested" { for a in [1, 2] { for b in [1, 2] { '
            'match b { 1 => { let h = callback.schedule(after: a * 100 + b) h.cancel() break } '
            '_ => { let h = callback.schedule(after: a * 100 + b) h.cancel() continue } } } } return 204 }\n'
            'route POST "/loop_match_effect_headers" { for n in [1, 2, 3] { '
            'match req.header("X-Allow").or("") { "yes" => { let h = callback.schedule(after: 100) '
            'h.cancel() continue } _ => { let h = callback.schedule(after: 100) h.cancel() break } } '
            '} if req.header("X-Allow") == "yes" { return 204 } else { return 403 } }\n'
            'route POST "/loop_match_effect_bool" { for flag in [false, true] { match flag { '
            'false => { let h = callback.schedule(after: 100) h.cancel() continue } '
            '_ => { let h = callback.schedule(after: 100) h.cancel() break } } } return 204 }\n'
            'route POST "/loop_match_effect_outer" { let h = callback.schedule(after: 1000) '
            'for n in [1, 2, 3] { match n { 1 => { let ok = h.reschedule(after: n * 100) '
            'guard ok else { return 503 } continue } _ => { h.cancel() break } } } return 204 }\n'
            'route POST "/loop_fire" { for n in [1, 2, 3] { '
            'let h = callback.schedule(after: 20) guard h.scheduled && h.error == "" '
            'else { return 503 } } return 204 }\n'
            'route POST "/self_start" { let h = recurring.schedule(after: 10ms) '
            'if h.scheduled { return 204 } else { return 503 } }\n'
            'route POST "/self_stop" { recurring.cancel() return 204 }\n'
            'route POST "/admit" { let h = callback.schedule(after: 60s) '
            'if h.scheduled { return 204 } else { '
            'if h.error == "capacity" { return 429 } else { return 503 } } }\n'
        )
        log_path = path / "stderr"
        with log_path.open("w") as log:
            process = subprocess.Popen(
                [binary, str(source), "--backend", backend, "--shards", "2", "--no-pin", "--metrics"],
                stdout=log, stderr=log,
            )
            try:
                listening = None
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    contents = log_path.read_text()
                    if process.poll() is not None:
                        if backend == "io_uring" and "io_uring is unavailable" in contents:
                            return 77
                        raise RuntimeError(contents)
                    listening = re.search(r"Listening on port (\d+)", contents)
                    if listening:
                        break
                    time.sleep(0.02)
                assert listening, log_path.read_text()
                connection = http.client.HTTPConnection("127.0.0.1", int(listening[1]), timeout=2)
                try:
                    def starts():
                        connection.request("GET", "/metrics")
                        response = connection.getresponse()
                        body = response.read().decode()
                        assert response.status == 200, body
                        return int(re.search(
                            r'outcome="started"\} (\d+)', body)[1])

                    deadline = time.monotonic() + 2
                    while starts() < 2 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() == 2
                    time.sleep(0.6)
                    assert starts() == 2
                    for route in ("/cancel", "/zero", "/invalid", "/bare", "/dynamic"):
                        connection.request("POST", route)
                        response = connection.getresponse()
                        response.read()
                        assert response.status == 204, (route, response.status, log_path.read_text())
                    for route in ("/guarded", "/branch", "/guard_else", "/match", "/wait_branch", "/loop_if", "/loop_if_break",
                                  "/loop_match", "/loop_match_guard", "/loop_match_effect_headers"):
                        for headers, expected in (({}, 403), ({"X-Allow": "yes"}, 204)):
                            connection.request("POST", route, headers=headers)
                            response = connection.getresponse()
                            response.read()
                            assert response.status == expected, (route, response.status, log_path.read_text())
                    deadline = time.monotonic() + 2
                    while starts() < 3 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() == 3
                    time.sleep(0.3)
                    assert starts() == 3
                    connection.request("POST", "/guard_else_fire")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 403
                    deadline = time.monotonic() + 2
                    while starts() < 4 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() == 4
                    # A schedule before a failed guard runs; the later cancellation must not.
                    connection.request("POST", "/between")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 403
                    deadline = time.monotonic() + 2
                    while starts() < 5 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() == 5
                    connection.request("POST", "/between", headers={"X-Allow": "yes"})
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    time.sleep(0.2)
                    assert starts() == 5
                    for route in ("/wait_cancel", "/wait_after", "/wait_invalid", "/wait_event"):
                        connection.request("POST", route)
                        response = connection.getresponse()
                        response.read()
                        assert response.status == 204, (route, response.status, log_path.read_text())
                    time.sleep(0.3)
                    assert starts() == 5
                    connection.request("POST", "/wait_expired")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    assert starts() == 6
                    connection.request("POST", "/self_start")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    deadline = time.monotonic() + 2
                    while starts() < 8 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() >= 8
                    connection.request("POST", "/self_stop")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    stopped = starts()
                    time.sleep(0.3)
                    assert starts() == stopped
                    for route in ("/loop_cancel", "/loop_control", "/loop_outer", "/loop_nested",
                                  "/loop_fail", "/loop_fail_skip", "/loop_fail_nested", "/loop_fail_outer",
                                  "/loop_if_continue", "/loop_if_nested", "/loop_match_outer", "/loop_match_payload", "/loop_body_guard", "/loop_body_guard_fail",
                                  "/loop_effect_control", "/loop_effect_nested", "/loop_effect_outer",
                                  "/loop_match_effect_control", "/loop_match_effect_nested", "/loop_match_effect_bool", "/loop_match_effect_outer"):
                        connection.request("POST", route)
                        response = connection.getresponse()
                        response.read()
                        assert response.status == 204, (route, response.status, log_path.read_text())
                    connection.request("POST", "/loop_fail", headers={"X-Allow": "yes"})
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    time.sleep(0.3)
                    assert starts() == stopped
                    connection.request("POST", "/loop_body_guard_invalid")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 422
                    connection.request("POST", "/loop_guard_fire")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 403
                    deadline = time.monotonic() + 2
                    while starts() < stopped + 1 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    assert starts() == stopped + 1
                    connection.request("POST", "/loop_fire")
                    response = connection.getresponse()
                    response.read()
                    assert response.status == 204
                    deadline = time.monotonic() + 2
                    while starts() < stopped + 4 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    time.sleep(0.1)
                    assert starts() == stopped + 4
                    for index in range(65):
                        connection.request("POST", "/admit")
                        response = connection.getresponse()
                        response.read()
                        assert response.status == (204 if index < 64 else 429), (index, response.status)
                finally:
                    connection.close()
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
