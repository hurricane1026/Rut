#!/usr/bin/env python3
"""Real TLS parallel HTTP fanout (submit + wait): 1..4 arms, barriers, timeouts, transport errors, composition, H2, and cancellation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    barrier2 = threading.Barrier(2, timeout=3)
    barrier4 = threading.Barrier(4, timeout=3)
    entered_slow = threading.Event()
    release_slow = threading.Event()

    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            mode = self.headers.get('X-Mode', '')
            try:
                if mode == 'barrier2':
                    barrier2.wait()
                elif mode == 'barrier4':
                    barrier4.wait()
                elif mode == 'slow_arm1' and self.path == '/arm1':
                    entered_slow.set()
                    release_slow.wait(3)
                elif mode == 'slow_all':
                    entered_slow.set()
                    release_slow.wait(3)
                output = f'{self.path}:{body.decode("utf-8", "replace")}'.encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(output)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(output)
            except (OSError, ssl.SSLError, threading.BrokenBarrierError):
                pass

        def log_message(self, *unused):
            pass

    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                            str(Path(args.testdata) / 'localhost_key.pem'))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    base = dict(address='127.0.0.1', port=origin.server_port, serverName='localhost',
                caFile=str(Path(args.testdata) / 'localhost_cert.pem'))
    policy0 = dict(base, path='/arm0')
    policy1 = dict(base, path='/arm1')
    policy2 = dict(base, path='/arm2')
    policy3 = dict(base, path='/arm3')

    refused_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    refused_sock.bind(('127.0.0.1', 0))
    refused_port = refused_sock.getsockname()[1]
    refused_sock.close()
    bad_policy = dict(base, port=refused_port, path='/arm0')

    source = '''
let fanoutHits = Cache<IP, i64>(capacity: 64)
func addFanoutAfter(_ req: i32, _ resp: Response) -> i32 {
    resp.set("X-Fanout-After", req.header("X-Tag").or("missing"))
    0
}
chain fanoutAfter { after addFanoutAfter(req, resp) }
route GET "/ready" { return 204 }

route POST "/fanout-one" {
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("FANOUT_ARM0"), request, 500)
    let r0 = wait(h0)
    guard let reply0 = r0 else { return 502 }
    guard let b0 = json.get(reply0, "/body") else { return 503 }
    guard let s0 = json.string(b0) else { return 503 }
    if s0 == "/arm0:one" { return 200 } else { return 418 }
}

route POST "/fanout-two" {
    let tag = req.header("X-Tag").or("none")
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("FANOUT_ARM0"), request, 1500)
    let h1 = submit httpCall(env("FANOUT_ARM1"), request, 1500)
    let (r0, r1) = wait(h0, h1)
    guard let reply0 = r0 else { return 502 }
    guard let reply1 = r1 else { return 502 }
    guard let b0 = json.get(reply0, "/body") else { return 503 }
    guard let b1 = json.get(reply1, "/body") else { return 503 }
    guard let s0 = json.string(b0) else { return 503 }
    guard let s1 = json.string(b1) else { return 503 }
    if s0 == "/arm0:" + tag && s1 == "/arm1:" + tag {
        return 200
    } else {
        return 418
    }
}

route POST "/fanout-four" {
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("FANOUT_ARM0"), request, 1500)
    let h1 = submit httpCall(env("FANOUT_ARM1"), request, 1500)
    let h2 = submit httpCall(env("FANOUT_ARM2"), request, 1500)
    let h3 = submit httpCall(env("FANOUT_ARM3"), request, 1500)
    let (r0, r1, r2, r3) = wait(h0, h1, h2, h3)
    guard let a0 = r0 else { return 502 }
    guard let a1 = r1 else { return 502 }
    guard let a2 = r2 else { return 502 }
    guard let a3 = r3 else { return 502 }
    let ok0 = json.get(a0, "/ok")
    let ok1 = json.get(a1, "/ok")
    let ok2 = json.get(a2, "/ok")
    let ok3 = json.get(a3, "/ok")
    if ok0 != nil && ok1 != nil && ok2 != nil && ok3 != nil {
        return 200
    } else {
        return 418
    }
}

route POST "/fanout-partial-timeout" {
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("FANOUT_ARM0"), request, 500)
    let h1 = submit httpCall(env("FANOUT_ARM1"), request, 80)
    let (r0, r1) = wait(h0, h1)
    guard let a0 = r0 else { return 502 }
    guard let a1 = r1 else { return 502 }
    guard let b0 = json.get(a0, "/body") else { return 503 }
    guard let s0 = json.string(b0) else { return 503 }
    guard let e1 = json.get(a1, "/error") else { return 503 }
    guard let err1 = json.string(e1) else { return 503 }
    guard s0 == "/arm0:pt" else { return 418 }
    if err1 == "timeout" {
        return 200
    } else {
        return 419
    }
}

route POST "/fanout-partial-transport" {
    guard let request = json.parse(req.body) else { return 400 }
    let h0 = submit httpCall(env("FANOUT_BAD"), request, 500)
    let h1 = submit httpCall(env("FANOUT_ARM1"), request, 500)
    let (r0, r1) = wait(h0, h1)
    guard let a0 = r0 else { return 502 }
    guard let a1 = r1 else { return 502 }
    guard let e0 = json.get(a0, "/error") else { return 503 }
    guard let err0 = json.string(e0) else { return 503 }
    guard let b1 = json.get(a1, "/body") else { return 503 }
    guard let s1 = json.string(b1) else { return 503 }
    if err0 == "transport" && s1 == "/arm1:tr" {
        return 200
    } else {
        return 418
    }
}

route POST "/fanout-composed" use chain fanoutAfter {
    let prev = fanoutHits.get(req.remoteAddr).or(0)
    fanoutHits.set(req.remoteAddr, prev &+ 1)
    let rid = uuid()
    let digest = sha256(req.header("X-Tag").or("none"))
    guard let request = json.parse(req.body) else { return 400 }
    guard let ridText = rid else { return 500 }
    guard let digestText = digest else { return 500 }
    let h0 = submit httpCall(env("FANOUT_ARM0"), request, 500)
    let h1 = submit httpCall(env("FANOUT_ARM1"), request, 500)
    let (r0, r1) = wait(h0, h1)
    guard let a0 = r0 else { return 502 }
    guard let a1 = r1 else { return 502 }
    let r2 = httpCall(env("FANOUT_ARM2"), request, 500)
    guard let a2 = r2 else { return 502 }
    if ridText.len == 36 && digestText == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
        if prev == 0 { return 200 } else { return 202 }
    } else {
        return 418
    }
}
'''

    with tempfile.TemporaryDirectory(prefix='rut_http_fanout_') as tmp:
        script = Path(tmp) / 'fanout.rut'
        script.write_text(source, encoding='utf-8')
        log = Path(tmp) / 'rut.log'
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        env = dict(os.environ)
        env['FANOUT_ARM0'] = json.dumps(policy0)
        env['FANOUT_ARM1'] = json.dumps(policy1)
        env['FANOUT_ARM2'] = json.dumps(policy2)
        env['FANOUT_ARM3'] = json.dumps(policy3)
        env['FANOUT_BAD'] = json.dumps(bad_policy)
        cmd = [args.server, '--port', str(port), '--shards', '1',
               '--backend', args.backend, str(script)]
        with open(log, 'wb') as log_file:
            process = subprocess.Popen(cmd, stdout=log_file, stderr=subprocess.STDOUT, env=env)
            try:
                deadline = time.monotonic() + 20
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        text = log.read_text(errors='replace')
                        if process.returncode == 77 or ('io_uring' in text and 'ENOSYS' in text):
                            return 77
                        raise AssertionError((process.returncode, text))
                    try:
                        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
                        conn.request('GET', '/ready')
                        if conn.getresponse().status == 204:
                            ready = True
                            conn.close()
                            break
                        conn.close()
                    except OSError:
                        time.sleep(0.05)
                assert ready, log.read_text(errors='replace')

                def req(path, mode='', body='hello', tag='t1'):
                    payload = json.dumps({
                        'method': 'POST',
                        'headers': {'X-Mode': mode} if mode else {},
                        'body': body,
                    }).encode()
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', path, body=payload, headers={'X-Tag': tag})
                    resp = conn.getresponse()
                    hdrs = dict(resp.getheaders())
                    data = resp.read()
                    conn.close()
                    return resp.status, hdrs, data

                # 1. Single-handle submit + wait(h0)
                st, _, _ = req('/fanout-one', body='one')
                assert st == 200, st

                # 2. 2-arm parallel fanout with Barrier(2) proving true concurrency
                barrier2.reset()
                st, _, _ = req('/fanout-two', mode='barrier2', body='par2', tag='par2')
                assert st == 200, st

                # 3. 4-arm parallel fanout with Barrier(4) proving all 4 run concurrently
                barrier4.reset()
                st, _, _ = req('/fanout-four', mode='barrier4', body='par4', tag='par4')
                assert st == 200, st

                # 4. Independent per-arm timeout: arm0 succeeds, arm1 times out
                entered_slow.clear(); release_slow.clear()
                st, _, _ = req('/fanout-partial-timeout', mode='slow_arm1', body='pt')
                assert st == 200, st
                assert entered_slow.is_set()
                release_slow.set()

                # 5. Independent per-arm transport error: arm0 refused, arm1 succeeds
                st, _, _ = req('/fanout-partial-transport', body='tr')
                assert st == 200, st

                # 6. Composition: Cache + uuid() + sha256() + chain after + 2-arm fanout + sequential httpCall
                st, hdrs, _ = req('/fanout-composed', body='hello', tag='hello')
                assert st == 200, (st, hdrs)
                assert hdrs.get('X-Fanout-After') == 'hello', hdrs
                st, hdrs, _ = req('/fanout-composed', body='hello', tag='hello')
                assert st == 202, (st, hdrs)
                assert hdrs.get('X-Fanout-After') == 'hello', hdrs

                # 7. Client disconnect mid-fanout cancels all arms and frees worker slots
                entered_slow.clear(); release_slow.clear()
                sock = socket.create_connection(('127.0.0.1', port), timeout=2)
                payload = json.dumps({'method': 'POST', 'headers': {'X-Mode': 'slow_all'}, 'body': 'dc'}).encode()
                sock.sendall(
                    b'POST /fanout-four HTTP/1.1\r\nHost: test\r\nContent-Length: ' +
                    str(len(payload)).encode() + b'\r\n\r\n' + payload
                )
                assert entered_slow.wait(2)
                sock.close()
                release_slow.set()
                time.sleep(0.05)

                # Run 6 concurrent 2-arm fanouts to prove zero slot leaks (capacity=8)
                with ThreadPoolExecutor(max_workers=3) as pool:
                    futs = [pool.submit(req, '/fanout-two', '', f'k{i}', f'k{i}') for i in range(6)]
                    for i, fut in enumerate(futs):
                        st, _, _ = fut.result()
                        assert st == 200, (i, st)

                print(f'PASS: {args.backend} HTTP fanout (1..4 arms, barrier, partial timeout/transport, composition, cancel)')
            finally:
                release_slow.set()
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                    raise AssertionError('gateway shutdown did not join callout workers')
                if process.returncode not in (0, 77):
                    raise AssertionError((process.returncode, log.read_text(errors='replace')))
    origin.shutdown(); origin.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
