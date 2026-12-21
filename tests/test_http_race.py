#!/usr/bin/env python3
"""Real TLS HTTP race callouts: 2-HTTP race, HTTP+timer race, errors, H2, and cancellation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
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
import uuid

from auth_h2_fixture import request as h2_request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    args = parser.parse_args()

    received = []
    both_echoes = threading.Barrier(2, timeout=3)
    lock = threading.Lock()
    entered_a, release_a = threading.Event(), threading.Event()
    entered_b, release_b = threading.Event(), threading.Event()

    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            mode = self.headers.get('X-Mode', '')
            with lock:
                received.append((self.path, mode, body))
            if self.path == '/arm0':
                if mode in ('slow0', 'slow_both'):
                    entered_a.set()
                    release_a.wait(3)
                else:
                    time.sleep(0.015)
            elif self.path == '/arm1':
                if mode in ('slow1', 'slow_both'):
                    entered_b.set()
                    release_b.wait(3)
                else:
                    time.sleep(0.015)
            if self.path in ('/echo0', '/echo1'):
                # Force a suspension and observe both requests before either can win.
                both_echoes.wait()
                output = body
            else:
                output = f'{self.path}:{body.decode("utf-8", "replace")}'.encode()
            try:
                self.send_response(200)
                self.send_header('Content-Length', str(len(output)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(output)
            except (OSError, ssl.SSLError):
                pass

        def log_message(self, *unused):
            pass

    origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(Path(args.testdata) / 'localhost_cert.pem'),
                            str(Path(args.testdata) / 'localhost_key.pem'))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    threading.Thread(target=origin.serve_forever, daemon=True).start()

    policy0 = dict(address='127.0.0.1', port=origin.server_port, serverName='localhost',
                   caFile=str(Path(args.testdata) / 'localhost_cert.pem'), path='/arm0')
    policy1 = dict(policy0, path='/arm1')
    # Refused port for transport-error race test
    refused_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    refused_sock.bind(('127.0.0.1', 0))
    refused_port = refused_sock.getsockname()[1]
    refused_sock.close()
    bad_policy = dict(policy0, port=refused_port, path='/arm0')

    source = '''
let marks = Cache<IP, i64>(capacity: 64)
route GET "/ready" { return 204 }
route POST "/mark" {
    let previous = marks.get(req.remoteAddr).or(0)
    marks.set(req.remoteAddr, 22)
    if previous == 11 { return 204 } else { return 409 }
}
route POST "/race-cache" {
    let previous = marks.get(req.remoteAddr).or(0)
    marks.set(req.remoteAddr, 11)
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        a = httpCall(env("RACE_ARM0"), request, 2000) => {
            guard let reply = a else { return 502 }
            guard let status = json.get(reply, "/status") else { return 502 }
            guard json.int(status).or(0) == 200 else { return 502 }
            guard previous == 0 else { return 409 }
            if marks.get(req.remoteAddr).or(0) == 22 { return 204 } else { return 412 }
        }
        timer(2000) => { return 504 }
    }
}
route POST "/race-two" use chain trace {
    let tag = req.header("X-Tag").or("none")
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        a = httpCall(env("RACE_ARM0"), request, 400) => {
            guard let reply = a else { return 502 }
            guard let bval = json.get(reply, "/body") else { return 503 }
            guard let body = json.string(bval) else { return 503 }
            if body == "/arm0:" + tag {
                return 200
            } else {
                return 418
            }
        }
        b = httpCall(env("RACE_ARM1"), request, 400) => {
            guard let reply = b else { return 502 }
            guard let bval = json.get(reply, "/body") else { return 503 }
            guard let body = json.string(bval) else { return 503 }
            if body == "/arm1:" + tag {
                return 201
            } else {
                return 418
            }
        }
    }
}
route POST "/race-timeout" {
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        a = httpCall(env("RACE_ARM0"), request, 80) => {
            guard let reply = a else { return 502 }
            guard let eval = json.get(reply, "/error") else { return 500 }
            guard let err = json.string(eval) else { return 500 }
            if err == "timeout" {
                return 200
            } else {
                return 500
            }
        }
        b = httpCall(env("RACE_ARM1"), request, 80) => {
            guard let reply = b else { return 502 }
            guard let eval = json.get(reply, "/error") else { return 500 }
            guard let err = json.string(eval) else { return 500 }
            if err == "timeout" {
                return 201
            } else {
                return 500
            }
        }
    }
}
route POST "/race-transport" {
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        a = httpCall(env("RACE_BAD"), request, 400) => {
            guard let reply = a else { return 502 }
            guard let eval = json.get(reply, "/error") else { return 500 }
            guard let err = json.string(eval) else { return 500 }
            if err == "transport" {
                return 200
            } else {
                return 500
            }
        }
        b = httpCall(env("RACE_ARM1"), request, 400) => {
            guard let reply = b else { return 502 }
            return 201
        }
    }
}
route POST "/race-http-timer" use chain trace {
    let tag = req.header("X-Tag").or("none")
    let pending = uuid()
    guard let id = pending else { return 503 }
    let signature = hmacSha256("fixture", id)
    let size = req.body.len + 1
    guard !size.overflow else { return 413 }
    guard let original = json.parse(req.body) else { return 400 }
    guard let payload = json.value(id + ":" + tag) else { return 503 }
    guard let request = json.set(original, "/body", payload) else { return 503 }
    wait any {
        a = httpCall(env("RACE_ARM0"), request, 500) => {
            guard let reply = a else { return 502 }
            guard let bval = json.get(reply, "/body") else { return 503 }
            guard let body = json.string(bval) else { return 503 }
            if body == "/arm0:" + id + ":" + tag {
                return 200
            } else {
                return 418
            }
        }
        timer(90) => {
            guard let digest = signature else { return 503 }
            guard digest == hmacSha256("fixture", id).or("") else { return 500 }
            if tag == "ht2" {
                return 504
            } else {
                return 418
            }
        }
    }
}
route POST "/race-timer-http" {
    let tag = req.header("X-Tag").or("none")
    guard let request = json.parse(req.body) else { return 400 }
    wait any {
        timer(90) => {
            if tag == "th2" {
                return 504
            } else {
                return 418
            }
        }
        b = httpCall(env("RACE_ARM1"), request, 500) => {
            guard let reply = b else { return 502 }
            guard let bval = json.get(reply, "/body") else { return 503 }
            guard let body = json.string(bval) else { return 503 }
            if body == "/arm1:" + tag {
                return 200
            } else {
                return 418
            }
        }
    }
}

func waitDigest(_ data: str) => sha256(data)
route GET "/wait-any-id" use chain trace {
    let signature = waitDigest(req.header("X-Tag").or(""))
    wait any {
        downstream.recv() => { return 408 }
        timer(5) => {
            if signature.or("") == sha256("fixture").or("") { return 204 } else { return 403 }
        }
    }
}
'''

    with tempfile.TemporaryDirectory(prefix='rut_http_race_') as tmp:
        script = Path(tmp) / 'race.rut'
        examples = Path(__file__).resolve().parents[1] / 'examples'
        for name in ('http-race-id.rut', 'wait-request-id.rut', 'wait-cache.rut',
                     'wait-chain-after.rut'):
            source += (examples / name).read_text(encoding='utf-8')
        script.write_text(source, encoding='utf-8')
        log = Path(tmp) / 'rut.log'
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        env = dict(os.environ)
        env['RACE_ARM0'] = json.dumps(policy0)
        env['RACE_ARM1'] = json.dumps(policy1)
        env['RACE_BAD'] = json.dumps(bad_policy)
        env['ECHO_ARM0'] = json.dumps(dict(policy0, path='/echo0'))
        env['ECHO_ARM1'] = json.dumps(dict(policy0, path='/echo1'))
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
                        if process.returncode == 77 or 'io_uring' in text and 'ENOSYS' in text:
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

                def check_trace(response, tag):
                    assert response.getheader('X-Trace') == tag, response.getheaders()
                    assert response.headers.get_all('X-Stage') == ['after'], response.getheaders()
                    assert response.getheader('Server') is None, response.getheaders()

                def req(path, mode='', body='hello', tag='t1'):
                    payload = json.dumps({
                        'method': 'POST',
                        'headers': {'X-Mode': mode} if mode else {},
                        'body': body,
                    }).encode()
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.request('POST', path, body=payload, headers={'X-Tag': tag})
                    resp = conn.getresponse()
                    data = resp.read()
                    if path in ('/race-two', '/race-http-timer'):
                        check_trace(resp, tag)
                    conn.close()
                    return resp.status, data

                # The connection is reused, but each request has its own event frame.
                client = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    for path, tag, expected in [('/wait-trace', 'one', 204),
                                                ('/wait-trace', None, 400),
                                                ('/wait-trace', 'deny', 403),
                                                ('/wait-trace', 'two', 204),
                                                ('/wait-id', '', 204),
                                                ('/wait-any-id', 'other', 403),
                                                ('/wait-any-id', 'fixture', 204),
                                                ('/wait-id', '', 204)]:
                        client.request('GET', path, headers={'X-Tag': tag} if tag else {})
                        response = client.getresponse()
                        response.read()
                        assert response.status == expected, (path, response.status)
                        if path == '/wait-id':
                            assert response.getheader('X-Stage') is None
                            assert response.getheader('X-Trace') is None
                        else:
                            check_trace(response, tag)
                        assert not response.will_close
                finally:
                    client.close()
                assert h2_request(port, '/wait-id', [])[0] == 204

                # A pre-wait miss survives the write. A second request sees the hit.
                assert req('/wait-cache')[0] == 200
                assert req('/wait-cache')[0] == 204
                assert h2_request(port, '/wait-cache', [], method='POST')[0] == 204

                # Hold the HTTPS origin until a second request has observed and
                # updated the same key on this shard. Resume must not replay the set.
                entered_a.clear()
                release_a.clear()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(req, '/race-cache', mode='slow0')
                    try:
                        assert entered_a.wait(2)
                        assert req('/mark')[0] == 204
                    finally:
                        release_a.set()
                    assert pending.result(timeout=4)[0] == 204

                # The example sends identical bytes to both replicas and checks
                # the original values after resuming. Verify each request independently.
                for _ in range(2):
                    with lock:
                        start = len(received)
                    status, _ = req('/race-id')
                    assert status == 204, status
                    with lock:
                        pair = received[start:]
                    assert len(pair) == 2, pair
                    assert {row[0] for row in pair} == {'/echo0', '/echo1'}, pair
                    assert pair[0][2] == pair[1][2], pair
                    request_id, digest = pair[0][2].split(b':')
                    assert uuid.UUID(request_id.decode('ascii')).version == 4
                    assert digest == hashlib.sha256(request_id).hexdigest().encode('ascii')

                # 1. 2-HTTP race: arm0 wins (arm1 slow), then arm1 wins (arm0 slow)
                entered_b.clear(); release_b.clear()
                status, _ = req('/race-two', mode='slow1', body='fast0', tag='fast0')
                assert status == 200, status
                release_b.set()

                entered_a.clear(); release_a.clear()
                status, _ = req('/race-two', mode='slow0', body='fast1', tag='fast1')
                assert status == 201, status
                release_a.set()

                # 2. 2-HTTP race: both arms time out
                entered_a.clear(); release_a.clear()
                entered_b.clear(); release_b.clear()
                status, _ = req('/race-timeout', mode='slow_both', body='to')
                assert status == 200, status
                release_a.set(); release_b.set()

                # 3. 2-HTTP race: arm0 transport error beats slow arm1
                entered_b.clear(); release_b.clear()
                status, _ = req('/race-transport', mode='slow1', body='tr')
                assert status == 200, status
                release_b.set()

                # 4. 1-HTTP + 1-Timer race (HTTP arm 0, Timer arm 1)
                status, _ = req('/race-http-timer', mode='', body='ht1', tag='ht1')
                assert status == 200, status

                entered_a.clear(); release_a.clear()
                status, _ = req('/race-http-timer', mode='slow0', body='ht2', tag='ht2')
                assert status == 504, status
                assert entered_a.is_set()
                release_a.set()

                # 5. 1-Timer + 1-HTTP race (Timer arm 0, HTTP arm 1)
                status, _ = req('/race-timer-http', mode='', body='th1', tag='th1')
                assert status == 200, status

                entered_b.clear(); release_b.clear()
                status, _ = req('/race-timer-http', mode='slow1', body='th2', tag='th2')
                assert status == 504, status
                assert entered_b.is_set()
                release_b.set()

                # 6. Client disconnect during pending 2-HTTP race cancels both arms and frees slots
                entered_a.clear(); release_a.clear()
                entered_b.clear(); release_b.clear()
                sock = socket.create_connection(('127.0.0.1', port), timeout=2)
                payload = json.dumps({'method': 'POST', 'headers': {'X-Mode': 'slow_both'}, 'body': 'dc'}).encode()
                sock.sendall(
                    b'POST /race-two HTTP/1.1\r\nHost: test\r\nX-Tag: dc\r\nContent-Length: ' +
                    str(len(payload)).encode() + b'\r\n\r\n' + payload
                )
                assert entered_a.wait(2) or entered_b.wait(2)
                sock.close()
                release_a.set(); release_b.set()
                time.sleep(0.05)

                # Run 6 sequential + concurrent races to prove no worker slot leaks (capacity=8)
                with ThreadPoolExecutor(max_workers=3) as pool:
                    futs = [pool.submit(req, '/race-two', '', f'k{i}', f'k{i}') for i in range(6)]
                    for i, fut in enumerate(futs):
                        st, _ = fut.result()
                        assert st in (200, 201), (i, st)

                # 7. HTTP/2 race + RST_STREAM cancellation and stream reuse
                def frame(kind, flags, stream, payload=b''):
                    return (len(payload).to_bytes(3, 'big') + bytes((kind, flags)) +
                            stream.to_bytes(4, 'big') + payload)

                def h2_open():
                    s = socket.create_connection(('127.0.0.1', port), timeout=4)
                    s.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame(4, 0, 0))
                    return s

                def h2_send(s, stream, path, mode='', body='h2', tag='h2'):
                    data = json.dumps({
                        'method': 'POST',
                        'headers': {'X-Mode': mode} if mode else {},
                        'body': body,
                    }).encode()
                    fields = [
                        (':method', 'POST'),
                        (':path', path),
                        (':scheme', 'http'),
                        (':authority', 'localhost'),
                        ('x-tag', tag),
                    ]
                    block = b''
                    for name, value in fields:
                        nb, vb = name.encode(), value.encode()
                        block += bytes((0, len(nb))) + nb + bytes((len(vb),)) + vb
                    s.sendall(frame(1, 4, stream, block) + frame(0, 1, stream, data))

                def h2_wait_end(s, target):
                    def exact(size):
                        out = b''
                        while len(out) < size:
                            chunk = s.recv(size - len(out))
                            assert chunk, 'incomplete HTTP/2 frame'
                            out += chunk
                        return out
                    headers_payload = b''
                    while True:
                        head = exact(9)
                        payload = exact(int.from_bytes(head[:3], 'big'))
                        kind, flags = head[3:5]
                        stream = int.from_bytes(head[5:], 'big') & 0x7fffffff
                        if kind == 4 and not (flags & 1):
                            s.sendall(frame(4, 1, 0))
                        assert kind != 7, payload
                        if stream != target:
                            continue
                        assert kind != 3, payload
                        if kind == 1:
                            headers_payload += payload
                        if kind in (0, 1) and (flags & 1):
                            return headers_payload

                with h2_open() as h2s:
                    entered_b.clear(); release_b.clear()
                    h2_send(h2s, 1, '/race-two', mode='slow1', body='ZZZZZZ', tag='ZZZZZZ')
                    hdr = h2_wait_end(h2s, 1)
                    # These uppercase tags are shorter as raw HPACK strings.
                    assert hdr.count(b'ZZZZZZ') == 1, hdr
                    assert b'\x88' in hdr or b'200' in hdr, hdr
                    release_b.set()

                    # Suspend stream 3 on slow_both, reset it via RST_STREAM, then reuse stream 5
                    entered_a.clear(); release_a.clear()
                    entered_b.clear(); release_b.clear()
                    h2_send(h2s, 3, '/race-two', mode='slow_both', body='rst', tag='rst')
                    assert entered_a.wait(2) or entered_b.wait(2)
                    h2s.sendall(frame(3, 0, 3, (8).to_bytes(4, 'big')))
                    release_a.set(); release_b.set()

                    entered_a.clear(); release_a.clear()
                    h2_send(h2s, 5, '/race-two', mode='slow0', body='YYYYYY', tag='YYYYYY')
                    hdr5 = h2_wait_end(h2s, 5)
                    assert hdr5.count(b'YYYYYY') == 1 and b'ZZZZZZ' not in hdr5, hdr5
                    # HPACK :status 201 (indexed name 8 + Huffman "201" = 0x48 0x82 0x10 0x03)
                    assert b'201' in hdr5 or hdr5.startswith(b'\x48\x82\x10\x03'), hdr5
                    release_a.set()

                    # Reuse the connection for a request with live ID and digest values.
                    h2_send(h2s, 7, '/race-id')
                    hdr7 = h2_wait_end(h2s, 7)
                    assert hdr7.startswith(b'\x89') or b'204' in hdr7, hdr7

                print(f'PASS: {args.backend} HTTP race (2-HTTP, HTTP+timer, timeout, transport, cancel, H2)')
            finally:
                release_a.set(); release_b.set()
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
