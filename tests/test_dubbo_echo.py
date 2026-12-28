#!/usr/bin/env python3
"""Independent bounded Dubbo2 wire peer for the fixed Echo profile."""
import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import ssl
import struct
import sys
import subprocess
import tempfile
import threading
import time
from auth_h2_fixture import request as h2_request


def exact(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError()
        data += part
    return data


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(4)
            header = exact(self.request, 16)
            magic, flags, status, ident, size = struct.unpack('>HBBQI', header)
            assert (magic, flags, status, ident) == (0xdabb, 0xc2, 0, 1)
            body = exact(self.request, size)
            fields = []
            offset = 0
            for _ in range(6):
                length = body[offset]
                offset += 1
                fields.append(body[offset:offset + length])
                offset += length
            assert fields[:5] == [b'2.0.0', b'demo.EchoService', b'1.0.0', b'echo', b'Ljava/lang/String;']
            assert body[offset:] == b'H\x04path\x10demo.EchoService\x07version\x051.0.0Z'
            value = fields[5]
            if value == b'Ada':
                assert header.hex() == 'dabbc20000000000000000010000005f'
                assert body.hex() == '05322e302e301064656d6f2e4563686f5365727669636505312e302e30046563686f124c6a6176612f6c616e672f537472696e673b034164614804706174681064656d6f2e4563686f536572766963650776657273696f6e05312e302e305a'
            self.server.calls.append(value)
            mode = self.server.mode
            response = b'\x91' + bytes([len(value)]) + value
            if mode != 'legacy':
                response += b'N'
            if mode == 'bad94':
                response = b'\x94' + bytes([len(value)]) + value
            if mode == 'repeat':
                response += b'N'
            if mode == 'badbody':
                response += b'X'
            reply = bytearray(struct.pack('>HBBQI', 0xdabb, 2, 20, 1, len(response)) + response)
            if mode == 'magic': reply[0] = 0
            if mode == 'flags': reply[2] = 0x22
            if mode == 'status': reply[3] = 30
            if mode == 'id': reply[11] = 2
            if mode == 'length': reply[12:16] = b'\xff\xff\xff\xff'
            if mode == 'marker': reply[16] = 0x92
            if mode == 'value': reply[18] ^= 1
            if mode == 'attachment': reply[-1] = 0
            if mode == 'short': reply = reply[:10]
            if mode == 'timeout':
                time.sleep(1.5)
                return
            if mode == 'split':
                for byte in reply:
                    self.request.sendall(bytes([byte]))
            else:
                self.request.sendall(reply)
        except (OSError, EOFError):
            pass
        except BaseException as error:
            self.server.errors.append(error)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    for arg in ('server', 'source', 'testdata', 'backend', 'opt'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    certdir = Path(args.testdata)
    with Server(('127.0.0.1', 0), Peer) as peer, tempfile.TemporaryDirectory(prefix='rut-dubbo-') as tmp:
        peer.calls, peer.errors, peer.mode = [], [], ''
        thread = threading.Thread(target=peer.serve_forever, daemon=True)
        thread.start()
        source = Path(tmp) / 'dubbo-echo.rut'
        shutil.copy(args.source, source)
        shutil.copytree(Path(args.source).parent / 'clients', Path(tmp) / 'clients')
        env = dict(os.environ, DUBBO_ENDPOINT=json.dumps(dict(address='127.0.0.1', port=peer.server_address[1])))
        log_path = Path(tmp) / 'log'
        with log_path.open('w+') as log:
            proc = subprocess.Popen([args.server, '0', str(source), '--backend', args.backend, '--opt', args.opt,
                                     '--shards', '1', '--no-pin', '--drain', '0', '--h2', '--tls-cert',
                                     str(certdir / 'localhost_cert.pem'), '--tls-key', str(certdir / 'localhost_key.pem')],
                                    env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    output = log_path.read_text()
                    if proc.poll() is not None:
                        if args.backend == 'io_uring' and 'io_uring is unavailable' in output:
                            return 77
                        raise RuntimeError(output)
                    match = re.search(r'Listening on port (\d+) with', output)
                    if match: break
                    time.sleep(.05)
                else: raise RuntimeError('startup timeout')
                port = int(match[1])
                context = ssl.create_default_context(cafile=str(certdir / 'localhost_cert.pem'))
                h2 = ssl.create_default_context(cafile=str(certdir / 'localhost_cert.pem'))
                h2.set_alpn_protocols(['h2'])
                def request(value, use_h2):
                    if use_h2:
                        return h2_request(port, '/dubbo/echo', [], value, 'POST', h2)
                    with closing(http.client.HTTPSConnection('localhost', port, context=context, timeout=8)) as conn:
                        conn.request('POST', '/dubbo/echo', value)
                        response = conn.getresponse()
                        return response.status, response.read()
                for use_h2 in (False, True):
                    for mode, value in [('split', b'Ada'), ('legacy', b'x'), ('', b'a' * 31)]:
                        peer.mode = mode
                        assert request(value, use_h2) == (200, value)
                    for mode in ('magic', 'flags', 'status', 'id', 'length', 'marker', 'value', 'attachment', 'badbody', 'bad94', 'repeat', 'short', 'timeout'):
                        peer.mode = mode
                        code, body = request(b'Ada', use_h2)
                        assert code in (502, 504), (mode, code, body)
                        peer.mode = ''
                        assert request(b'Ada', use_h2) == (200, b'Ada')
                    peer.mode = ''
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        values = [b'concurrent1', b'concurrent2', b'concurrent3', b'concurrent4']
                        assert list(pool.map(lambda value: request(value, use_h2), values)) == [(200, value) for value in values]
                    count = len(peer.calls)
                    for value in (b'', b'a' * 32, b'\xff', b'abc\n'):
                        assert request(value, use_h2)[0] == 400
                    assert len(peer.calls) == count
                assert not peer.errors, peer.errors
            finally:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                peer.shutdown()
                thread.join()
    return 0


if __name__ == '__main__':
    sys.exit(main())
