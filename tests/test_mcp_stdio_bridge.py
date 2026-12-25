#!/usr/bin/env python3
"""Real Rut, fixed adapter and stdio fixture; SDK check is opt-in."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

KEY = 'local-test-key-0123456789abcdef0123456789abcdef'
ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def wait_line(proc, path, pattern):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        text = path.read_text()
        match = re.search(pattern, text)
        if match:
            return match
        if proc.poll() is not None:
            raise AssertionError(text)
        time.sleep(.05)
    raise AssertionError('startup timeout: ' + path.read_text())


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    conn.request(method, path, body, headers or {})
    response = conn.getresponse()
    data = response.read()
    status = response.status
    conn.close()
    return status, data


def event(response):
    event_type = None
    data = None
    while True:
        line = response.readline()
        if not line:
            raise AssertionError('unexpected SSE EOF')
        if line in (b'\n', b'\r\n'):
            if event_type and data is not None:
                return event_type, data
            continue
        if line.startswith(b'event:'):
            event_type = line.split(b':', 1)[1].strip().decode()
        if line.startswith(b'data:'):
            data = line.split(b':', 1)[1].strip().decode()


def run(server, backend, sdk, child_failure=False):
    with tempfile.TemporaryDirectory(prefix='rut-mcp-') as tmp:
        tmp = Path(tmp)
        adapter_log, rut_log = tmp / 'adapter.log', tmp / 'rut.log'
        with adapter_log.open('w+') as alog, rut_log.open('w+') as rlog:
            bridge = subprocess.Popen(['python3', '-I', str(ROOT / 'examples/mcp_stdio/bridge.py'), '--port', '0'], stdout=alog, stderr=alog)
            gateway = None
            try:
                bridge_port = int(wait_line(bridge, adapter_log, r'Listening on port (\d+)').group(1))
                port = free_port()
                source = (ROOT / 'examples/mcp-stdio-bridge.rut').read_text().replace('127.0.0.1:8080', f'127.0.0.1:{port}').replace('127.0.0.1:9000', f'127.0.0.1:{bridge_port}')
                path = tmp / 'gateway.rut'
                path.write_text(source)
                gateway = subprocess.Popen([server, str(path), '--backend', backend, '--shards', '1', '--no-pin', '--drain', '0'], env=dict(os.environ, MCP_BRIDGE_KEY=KEY), stdout=rlog, stderr=rlog)
                try:
                    wait_line(gateway, rut_log, r'Listening on port (\d+)')
                except AssertionError:
                    if backend == 'io_uring' and 'io_uring is unavailable' in rut_log.read_text():
                        return 77
                    raise
                base_headers = {'Host': f'127.0.0.1:{port}', 'X-Bridge-Key': KEY}
                assert request(port, 'GET', '/sse', headers={'Accept': 'text/event-stream'})[0] == 403
                assert request(port, 'GET', '/sse', headers=dict(base_headers, Origin='https://evil', Accept='text/event-stream'))[0] == 403
                assert request(port, 'GET', '/sse', headers=dict(base_headers, Host='evil', Accept='text/event-stream'))[0] == 403
                if sdk:
                    sdk_check(port, sdk)
                    return 0
                stream = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                stream.request('GET', '/sse', headers=dict(base_headers, Accept='text/event-stream'))
                response = stream.getresponse()
                assert response.status == 200
                kind, endpoint = event(response)
                assert kind == 'endpoint' and re.fullmatch(r'/messages\?session_id=[a-f0-9]{32}', endpoint)
                if child_failure:
                    children = Path(f'/proc/{bridge.pid}/task/{bridge.pid}/children').read_text().split()
                    assert len(children) == 1
                    os.kill(int(children[0]), 9)
                    remaining = response.read()
                    assert b'event: message' not in remaining
                    response.close()
                    stream.close()
                    bridge.wait(timeout=8)
                    return 0
                assert request(port, 'GET', '/sse', headers=dict(base_headers, Accept='text/event-stream'))[0] == 409
                headers = dict(base_headers, **{'Content-Type': 'application/json'})
                assert request(port, 'POST', '/messages?session_id=' + '0' * 32, b'{}', headers)[0] != 202
                assert request(port, 'POST', endpoint, b'x' * 4097, headers)[0] != 202
                premature = json.dumps({'jsonrpc':'2.0','id':9,'method':'tools/call','params':{'name':'echo_label','arguments':{'label':'early'}}}).encode()
                assert request(port, 'POST', endpoint, premature, headers)[0] != 202
                def send(obj, multiline=False):
                    raw = json.dumps(obj, indent=2 if multiline else None).encode()
                    status, _ = request(port, 'POST', endpoint, raw, headers)
                    assert status == 202, (status, obj)
                send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'test','version':'1'}}}, True)
                kind, data = event(response)
                assert kind == 'message' and json.loads(data)['id'] == 1
                send({'jsonrpc':'2.0','method':'notifications/initialized'})
                send({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
                kind, data = event(response)
                assert kind == 'message' and json.loads(data)['id'] == 2
                label = 'rut-test-label-47'
                send({'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'echo_label','arguments':{'label':label}}})
                kind, data = event(response)
                obj = json.loads(data)
                assert kind == 'message' and obj['id'] == 3 and label in json.dumps(obj['result'])
                response.close()
                stream.close()
                bridge.wait(timeout=8)
                return 0
            finally:
                for proc in (gateway, bridge):
                    if proc and proc.poll() is None:
                        proc.terminate()
                        try: proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)


def sdk_check(port, root):
    root = Path(root).resolve()
    code = r'''
import {Client} from "./client/index.js";
import {SSEClientTransport} from "./client/sse.js";
const transport = new SSEClientTransport(new URL(process.argv[1]), {requestInit:{headers:{"X-Bridge-Key":process.argv[2]}}});
const client = new Client({name:"rut-test",version:"1"});
try { await client.connect(transport); const list = await client.listTools();
if (!list.tools.some(t => t.name === "echo_label")) throw new Error("missing tool");
const result = await client.callTool({name:"echo_label",arguments:{label:"sdk-rut-839"}});
if (!JSON.stringify(result).includes("sdk-rut-839")) throw new Error("incorrect tool result");
} finally { await client.close(); }
'''
    esm = root / 'dist/esm'
    if not (esm / 'client/index.js').is_file() or not (esm / 'client/sse.js').is_file():
        raise RuntimeError('MCP_SDK_ROOT must point to an installed SDK package')
    # Import from the installed SDK's own module tree without writing to it.
    code = code.replace('"./client/index.js"', json.dumps((esm / 'client/index.js').as_uri())).replace('"./client/sse.js"', json.dumps((esm / 'client/sse.js').as_uri()))
    subprocess.run(['node', '--input-type=module', '-e', code, f'http://127.0.0.1:{port}/sse', KEY], check=True, timeout=30)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--sdk', action='store_true')
    args = parser.parse_args()
    sdk = os.environ.get('MCP_SDK_ROOT') if args.sdk else None
    if args.sdk and not sdk:
        raise SystemExit(77)
    outcome = run(args.server, args.backend, sdk)
    if outcome == 0 and not args.sdk:
        outcome = run(args.server, args.backend, None, child_failure=True)
    raise SystemExit(outcome)
