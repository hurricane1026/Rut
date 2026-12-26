from auth_h2_fixture import request
from pathlib import Path
import argparse
import hashlib
import http.client
import http.server
import json
import math
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time
d = Path(__file__).parent
parser = argparse.ArgumentParser()
for arg in ('server', 'testdata', 'backend', 'opt'):
    parser.add_argument('--' + arg, required=True)
args = parser.parse_args()
calls = []
mode = 'normal'

def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()
cache = {}
measured = []

def vector(text):
    words = text.split()
    groups = [['track', 'find'], ['package', 'parcel'], ['send', 'ship'], ['bill', 'invoice'], ['payment', 'charge']]
    return [sum((word in group for word in words)) for group in groups]

def similarity(a, b):
    dot = sum((i * j for i, j in zip(a, b)))
    return round(10000 * dot / math.sqrt(sum((i * i for i in a)) * sum((j * j for j in b))))

def semantic(path, data):
    space = data['space']
    key = data['key']
    text = data['text']
    assert space == 'alpha-v1-syn-v1' and key == digest(text)
    now = time.monotonic()
    if path == '/store':
        assert data['ttlMs'] == 2000 and data['label'] in ['delivery', 'billing']
        if mode != 'badack':
            cache[key] = (vector(text), data['label'], now + 2)
        return dict(space=space, key=key, label=data['label'] if mode != 'badlabelack' else 'other', stored=mode != 'badack')
    assert path == '/lookup'
    pairs = sorted([(similarity(vector(text), v), label, int((expiry - now) * 1000)) for v, label, expiry in cache.values() if expiry - now > 0.001], reverse=True)
    row = None
    if pairs:
        top, label, ttl = pairs[0]
        runner = pairs[1][0] if len(pairs) > 1 else 0
        measured.append((text, top, runner))
        row = dict(label=label, top=top, runner=runner, ttlMs=ttl)
        if mode == 'expired':
            row['ttlMs'] = 0
        if mode == 'negative':
            row['top'] = -1
        if mode == 'invalid':
            row['label'] = 'unexpected'
        if mode == 'overscore':
            row['top'] = 10001
        if mode == 'longttl':
            row['ttlMs'] = 2001
        if mode == 'ttlfloat':
            row['ttlMs'] = 1.5
        if mode == 'float':
            row['top'] = 9999.5
        if mode == 'rank':
            row.update(top=100, runner=200)
        if mode == 'extra':
            row['other'] = 1
    return dict(space=space if mode != 'space' else 'other', key=key if mode != 'digest' else 'other', candidate=row)

class H(http.server.BaseHTTPRequestHandler):

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        calls.append((self.path, data))
        assert not any((self.headers.get(h) for h in ['Authorization', 'Proxy-Authorization', 'Cookie', 'X-API-Key']))
        if self.path == '/chat':
            text = data['messages'][0]['content'].split('Input: ')[1]
            assert data == dict(model='alpha', messages=[dict(role='user', content='Classify: delivery or billing only. Input: ' + text)], stream=False, max_completion_tokens=128)
            label = 'billing' if any((x in text.split() for x in ['bill', 'payment', 'invoice', 'charge'])) else 'delivery'
            if mode == 'badlabel':
                label = 'uncertain'
            resp = dict(model='alpha', choices=[dict(finish_reason='stop', message=dict(role='assistant', content=label))])
        else:
            resp = semantic(self.path, data)
        body = json.dumps(resp).encode()
        active = mode.split('-', 1)
        fault = len(active) == 2 and self.path == '/' + active[0]
        self.send_response(500 if fault and active[1] == 'status' else 200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Type', 'text/plain' if fault and active[1] == 'media' else 'application/json')
        if fault and active[1] == 'cookie':
            self.send_header('Set-Cookie', 'x=1')
        if fault and active[1] == 'pragma':
            self.send_header('Pragma', 'no-cache')
        if mode == 'cookie':
            self.send_header('Set-Cookie', 'x=1')
        if mode == 'vary':
            self.send_header('Vary', 'Accept-Language')
        self.send_header('Cache-Control', mode if mode in ['private', 'no-store'] else active[1] if fault and active[1] in ['private', 'no-store'] else 'public, max-age=2')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass
s = http.server.HTTPServer(('127.0.0.1', 0), H)
crt = os.path.abspath(os.path.join(args.testdata, 'localhost_cert.pem'))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(crt, os.path.join(args.testdata, 'localhost_key.pem'))
s.socket = ctx.wrap_socket(s.socket, server_side=True)
threading.Thread(target=s.serve_forever, daemon=True).start()

if __name__ == '__main__':
    ps = []
    ports = []
    temp = tempfile.TemporaryDirectory()
    try:
        for b, opt in [(args.backend, args.opt), (args.backend, args.opt)]:
            env = dict(os.environ)
            for var, path in [('CHAT_ENDPOINT', '/chat'), ('MESSAGES_ENDPOINT', '/unused'), ('LOOKUP_ENDPOINT', '/lookup'), ('STORE_ENDPOINT', '/store')]:
                env[var] = json.dumps(dict(address='127.0.0.1', port=s.server_port, serverName='localhost', caFile=crt, path=path))
            log = Path(temp.name) / (str(len(ps)) + '.log')
            with log.open('wb') as output:
                p = subprocess.Popen([args.server, '0', str(d.parent / 'examples/ai-semantic-cache.rut'), '--backend', b, '--opt', opt, '--shards', '2', '--no-pin', '--drain', '0', '--h2'], stdout=output, stderr=subprocess.STDOUT, env=env)
            ps.append(p)
            deadline = time.monotonic() + 75
            while not (match := re.search('Listening on port (\\d+) with', log.read_text())):
                output = log.read_text()
                if 'io_uring is unavailable' in output:
                    raise SystemExit(77)
                assert p.poll() is None and time.monotonic() < deadline, output
                time.sleep(0.05)
            ports.append(int(match[1]))
            print('ready', b, ports, flush=True)

        def send(text, status, paths, h2=False, i=0, extra=None, label='delivery', raw=None):
            data = raw or json.dumps(dict(prompt=text)).encode()
            fields = {'Content-Type': 'application/json', **(extra or {})}
            n = len(calls)
            if h2:
                res, out = request(ports[i], '/classify', list(fields.items()), data, 'POST')
            else:
                c = http.client.HTTPConnection('127.0.0.1', ports[i], timeout=6)
                c.request('POST', '/classify', data, fields)
                r = c.getresponse()
                res, out = (r.status, r.read())
                c.close()
            observed = [c[0] for c in calls[n:]]
            print(text, res, observed, flush=True)
            assert (res, observed) == (status, paths), (text, res, out, observed)
            if res == 200:
                assert json.loads(out) == dict(label=label)
        for h in ['Authorization', 'Proxy-Authorization', 'Cookie', 'X-API-Key', 'Cache-Control', 'Pragma', 'Range']:
            send('track parcel', 400, [], extra={h: 'x'})
        send('alice@example.com', 422, [])
        send('ship', 415, [], extra={'Content-Type': 'text/plain'})
        send('ship', 415, [], extra={'Content-Encoding': 'gzip'})
        for raw in [b'{', b'{"prompt":"ship","prompt":"bill"}']:
            send('ship', 400, [], raw=raw)
        for raw in [b'{"prompt":3}', b'{"prompt":"ship","extra":1}', b'{"prompt":"Ship"}']:
            send('ship', 422, [], raw=raw)
        miss = ['/lookup', '/chat', '/store']
        cache.clear()
        send('ship parcel', 200, miss, True, 0, extra={'Proxy-Authorization': 'secret'})
        send('ship parcel', 200, ['/lookup'], True, 1)
        cache.clear()
        for i in (0, 1):
            cache.clear()
            send('track parcel', 200, miss, i=i)
            end = cache[digest('track parcel')][2]
            send('find package', 200, ['/lookup'], True, 1 - i)
            assert measured[-1][1:] == (10000, 0) and end == cache[digest('track parcel')][2]
            send('find invoice', 200, miss, True, i, label='billing')
            assert measured[-1][1:] == (5000, 0)
            send('track bill', 200, ['/lookup'], False, 1 - i, label='billing')
            assert measured[-1][1:] == (10000, 5000)
            cache[digest('find package')] = (vector('find package'), 'delivery', time.monotonic() + 1)
            send('track package', 200, miss, True, i)
            assert measured[-1][1:] == (10000, 10000)
            print('measured', measured[-4:])
            for mode in ['expired', 'negative', 'invalid', 'overscore', 'longttl', 'ttlfloat', 'float', 'rank', 'extra', 'digest', 'space']:
                send('track package', 503, ['/lookup'], i=i)
            mode = 'normal'
            cache.clear()
            send('track parcel', 200, miss, i=i)
            time.sleep(2.02)
            send('find package', 200, miss, i=i)
            cache.clear()
            mode = 'badack'
            send('track parcel', 503, miss, i=i)
            assert not cache
            mode = 'badlabelack'
            send('track parcel', 503, miss, i=i)
            cache.clear()
            for mode in ['badlabel']:
                send('track parcel', 502, ['/lookup', '/chat'], i=i)
                assert not cache
            for mode in ['vary', 'cookie', 'private', 'no-store']:
                send('track parcel', 503, ['/lookup'], i=i)
            for phase in ['lookup', 'chat', 'store']:
                for failure in ['cookie', 'pragma', 'media', 'status', 'private', 'no-store']:
                    cache.clear()
                    mode = phase + '-' + failure
                    expected = 502 if phase == 'chat' else 503
                    paths = {'lookup': ['/lookup'], 'chat': ['/lookup', '/chat'], 'store': miss}[phase]
                    send('track parcel', expected, paths, i=i)
            mode = 'normal'
        print('OK')
    finally:
        for p in ps:
            p.terminate()
            p.wait(timeout=5)
        s.shutdown()
        s.server_close()
        temp.cleanup()
