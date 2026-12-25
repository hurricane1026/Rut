#!/usr/bin/env python3
"""Bounded loopback bridge to one fixed offline MCP stdio fixture."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import tempfile

MAX_HEADER = 8192
MAX_BODY = 4096
MAX_LINE = 8192
IO_TIMEOUT = 5
SESSION_IDLE = 60
SESSION_ABSOLUTE = 300


def strict_object(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result
    def invalid(_):
        raise ValueError('non-finite number')
    value = json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(value, dict):
        raise ValueError('object required')
    return value


def compact(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')


class Bridge:
    def __init__(self, child):
        self.child = child
        self.session = None
        self.used = False
        self.phase = 'new'
        self.pending = None
        self.pending_method = None
        self.response_timeout = None
        self.queue = asyncio.Queue(maxsize=1)
        self.finished = asyncio.Event()
        self.session_done = asyncio.Event()
        self.session_task = None
        self.last_activity = asyncio.get_running_loop().time()
        self.connections = 0
        self.lock = asyncio.Lock()

    async def end(self):
        self.session = None
        self.finished.set()

    async def stdout_loop(self):
        try:
            while not self.finished.is_set():
                line = await self.child.stdout.readline()
                if not line or len(line) > MAX_LINE or not line.endswith(b'\n'):
                    break
                message = strict_object(line)
                if (message.get('jsonrpc') != '2.0' or self.pending is None or
                        (type(message.get('id')) is not type(self.pending)) or
                        message.get('id') != self.pending or 'result' not in message or
                        'error' in message or set(message) != {'jsonrpc', 'id', 'result'}):
                    break
                event = compact(message)
                if len(event) > MAX_LINE:
                    break
                method = self.pending_method
                self.pending = None
                self.pending_method = None
                if self.response_timeout:
                    self.response_timeout.cancel()
                    self.response_timeout = None
                if method == 'initialize':
                    self.phase = 'initialized_reply'
                self.last_activity = asyncio.get_running_loop().time()
                self.queue.put_nowait(event)
        except (ValueError, UnicodeError, RecursionError, asyncio.QueueFull, asyncio.LimitOverrunError):
            pass
        await self.end()

    async def timeout_response(self):
        await asyncio.sleep(IO_TIMEOUT)
        await self.end()

    async def send_http(self, writer, code, body=b'', extra=b''):
        reason = {202: b'Accepted', 400: b'Bad Request', 403: b'Forbidden',
                  404: b'Not Found', 409: b'Conflict', 413: b'Payload Too Large',
                  503: b'Service Unavailable'}[code]
        writer.write(b'HTTP/1.1 ' + str(code).encode() + b' ' + reason + b'\r\nContent-Length: ' +
                     str(len(body)).encode() + b'\r\nConnection: close\r\n' + extra + b'\r\n' + body)
        await asyncio.wait_for(writer.drain(), IO_TIMEOUT)

    async def chunk(self, writer, data):
        writer.write(f'{len(data):x}\r\n'.encode() + data + b'\r\n')
        await asyncio.wait_for(writer.drain(), IO_TIMEOUT)

    def validate(self, obj):
        if obj.get('jsonrpc') != '2.0' or not isinstance(obj.get('method'), str):
            return False
        if set(obj) - {'jsonrpc', 'id', 'method', 'params'}:
            return False
        method = obj['method']
        params = obj.get('params', {})
        if not isinstance(params, dict) or ('_meta' in params and not isinstance(params['_meta'], dict)):
            return False
        if method == 'notifications/initialized':
            return ('id' not in obj and self.phase == 'initialized_reply' and
                    not (set(params) - {'_meta'}))
        ident = obj.get('id')
        if isinstance(ident, bool) or not isinstance(ident, (str, int)):
            return False
        if isinstance(ident, str) and (not ident or len(ident) > 128):
            return False
        if isinstance(ident, int) and not -(2**53) < ident < 2**53:
            return False
        if method == 'initialize':
            return self.phase == 'new' and isinstance(params.get('protocolVersion'), str)
        if method == 'tools/list':
            return self.phase == 'ready' and not (set(params) - {'_meta'})
        if method == 'tools/call':
            args = params.get('arguments')
            return (self.phase == 'ready' and not (set(params) - {'name', 'arguments', '_meta'}) and
                    'name' in params and 'arguments' in params and
                    params.get('name') == 'echo_label' and isinstance(args, dict) and
                    set(args) == {'label'} and isinstance(args['label'], str) and
                    re.fullmatch(r'[A-Za-z0-9_-]{1,64}', args['label']) is not None)
        return False

    async def events(self, reader, writer):
        if self.used or self.session is not None:
            await self.send_http(writer, 409)
            return
        self.used = True
        self.session_task = asyncio.current_task()
        self.session = secrets.token_hex(16)
        self.last_activity = asyncio.get_running_loop().time()
        disconnected = None
        try:
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
                         b'Cache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n')
            await asyncio.wait_for(writer.drain(), IO_TIMEOUT)
            await self.chunk(writer, b'event: endpoint\ndata: /messages?session_id=' +
                             self.session.encode() + b'\n\n')
            started = asyncio.get_running_loop().time()
            disconnected = asyncio.create_task(reader.read(1))
            while not self.finished.is_set():
                now = asyncio.get_running_loop().time()
                if now - started >= SESSION_ABSOLUTE or now - self.last_activity >= SESSION_IDLE:
                    break
                if disconnected.done():
                    break
                try:
                    data = await asyncio.wait_for(self.queue.get(), 1)
                    await self.chunk(writer, b'event: message\ndata: ' + data + b'\n\n')
                except asyncio.TimeoutError:
                    if not self.finished.is_set():
                        await self.chunk(writer, b': heartbeat\n\n')
        finally:
            if disconnected:
                disconnected.cancel()
            await self.end()
            try:
                writer.write(b'0\r\n\r\n')
                await asyncio.wait_for(writer.drain(), IO_TIMEOUT)
            except (ConnectionError, asyncio.TimeoutError):
                pass

    async def client(self, reader, writer):
        self.connections += 1
        stream_started = False
        writing_child = False
        try:
            if self.connections > 8:
                await self.send_http(writer, 503)
                return
            raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), IO_TIMEOUT)
            if len(raw) > MAX_HEADER:
                await self.send_http(writer, 413)
                return
            lines = raw[:-4].split(b'\r\n')
            parts = lines[0].decode('ascii').split(' ')
            if len(parts) != 3 or parts[2] != 'HTTP/1.1':
                await self.send_http(writer, 400)
                return
            headers = {}
            for line in lines[1:]:
                if b':' not in line or line[:1] in (b' ', b'\t'):
                    raise ValueError('header')
                name, value = line.split(b':', 1)
                name = name.decode('ascii').lower()
                if name in headers:
                    raise ValueError('duplicate header')
                headers[name] = value.strip().decode('ascii')
            if ('host' not in headers or not headers['host'] or 'origin' in headers or
                    'cookie' in headers or 'transfer-encoding' in headers or
                    'content-encoding' in headers):
                await self.send_http(writer, 403)
                return
            method, target = parts[:2]
            if method == 'GET' and target == '/sse':
                if headers.get('accept') != 'text/event-stream' or headers.get('content-length', '0') != '0':
                    await self.send_http(writer, 400)
                    return
                stream_started = True
                await self.events(reader, writer)
                return
            if method != 'POST' or not re.fullmatch(r'/messages\?session_id=[0-9a-f]{32}', target):
                await self.send_http(writer, 404)
                return
            if self.session is None or target != '/messages?session_id=' + self.session:
                await self.send_http(writer, 404)
                return
            raw_length = headers.get('content-length', '')
            if not re.fullmatch(r'[0-9]{1,5}', raw_length) or headers.get('content-type') != 'application/json':
                await self.send_http(writer, 400)
                return
            size = int(raw_length)
            if size > MAX_BODY:
                await self.send_http(writer, 413)
                return
            body = await asyncio.wait_for(reader.readexactly(size), IO_TIMEOUT)
            obj = strict_object(body)
            async with self.lock:
                if self.session is None or target != '/messages?session_id=' + self.session:
                    await self.send_http(writer, 404)
                    return
                if self.pending is not None or not self.validate(obj):
                    await self.send_http(writer, 409)
                    return
                encoded = compact(obj)
                if len(encoded) + 1 > MAX_LINE:
                    await self.send_http(writer, 413)
                    return
                method = obj['method']
                if method == 'notifications/initialized':
                    self.phase = 'ready'
                else:
                    self.pending = obj['id']
                    self.pending_method = method
                writing_child = True
                self.child.stdin.write(encoded + b'\n')
                await asyncio.wait_for(self.child.stdin.drain(), IO_TIMEOUT)
                writing_child = False
                self.last_activity = asyncio.get_running_loop().time()
                if self.pending is not None:
                    self.response_timeout = asyncio.create_task(self.timeout_response())
                await self.send_http(writer, 202)
        except (ValueError, UnicodeError, RecursionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                asyncio.TimeoutError, ConnectionError, BrokenPipeError):
            if writing_child:
                await self.end()
            if not stream_started:
                try:
                    await self.send_http(writer, 400)
                except (ConnectionError, asyncio.TimeoutError):
                    pass
        finally:
            self.connections -= 1
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
            if self.session_task is asyncio.current_task():
                self.session_done.set()


async def run(port):
    fixture = Path(__file__).resolve().with_name('fixture_server.py')
    with tempfile.TemporaryDirectory(prefix='rut-mcp-stdio-') as workdir:
        child = await asyncio.create_subprocess_exec(
            sys.executable, '-I', '-u', str(fixture), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            cwd=workdir, env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'},
            close_fds=True, start_new_session=True, limit=MAX_LINE + 1)
        bridge = Bridge(child)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, bridge.finished.set)
        output = asyncio.create_task(bridge.stdout_loop())
        server = None
        try:
            server = await asyncio.start_server(bridge.client, '127.0.0.1', port,
                                                limit=MAX_HEADER + 1)
            actual = server.sockets[0].getsockname()[1]
            print(f'Listening on port {actual}', flush=True)
            try:
                await asyncio.wait_for(bridge.finished.wait(), SESSION_ABSOLUTE)
            except asyncio.TimeoutError:
                pass
        finally:
            if server:
                server.close()
                await server.wait_closed()
            await bridge.end()
            if bridge.session_task:
                try:
                    await asyncio.wait_for(bridge.session_done.wait(), 2)
                except asyncio.TimeoutError:
                    pass
            if bridge.response_timeout:
                bridge.response_timeout.cancel()
            child.stdin.close()
            try:
                await asyncio.wait_for(child.wait(), 2)
            except asyncio.TimeoutError:
                child.terminate()
                try:
                    await asyncio.wait_for(child.wait(), 2)
                except asyncio.TimeoutError:
                    child.kill()
                    await child.wait()
            output.cancel()
            await asyncio.gather(output, return_exceptions=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=9000)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error('port must be between 0 and 65535')
    return asyncio.run(run(args.port))


if __name__ == '__main__':
    sys.exit(main())
