#!/usr/bin/env python3
"""File-published Consumer signing keys and replicated claims across key generations."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

import test_auth_replay as replay
from test_auth_replay_durable import key, replicated_stores
from test_consumer_registry import consumer, credential, gateway as registry_gateway
from test_signing_key_registry import signed_request, webhook_request

OWNER = 'billing-provider'
OLD = 'old-webhook-material-01234567890123'
NEW = 'next-webhook-material-0123456789012'
ALT = 'other-signer-material-01234567890123'
ACTIVE = 'Consumer registry active on all shards'
REJECTED = 'Consumer registry reload rejected'


def snapshot(records, enabled=True):
    return dict(version=1, consumers=[consumer(OWNER, enabled, ['billing']), consumer('other')],
                credentials=records)


def multiple_signatures(port, event, keys):
    stamp = str(int(time.time()))
    signed = f'{event}.{stamp}.event'.encode()
    values = ['v1,' + base64.b64encode(hmac.digest(key.encode(), signed, 'sha256')).decode() for key in keys]
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.request('POST', '/webhook', b'event', {'webhook-id': event, 'webhook-timestamp': stamp,
                                                   'webhook-signature': ' '.join(values)})
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def static_registry(args, root, records):
    source = root / 'static.rut'
    source.write_text('''listen :8080
route POST "/signed" {
    guard let identity = consumerAuthenticateSignedRequest(env("AUTH_REGISTRY")) else { return 401 }
    guard let name = json.string(json.get(identity, "/credentialId").or(identity)) else { return 503 }
    return response(200, body: name)
}
route POST "/webhook" {
    guard let identity = consumerAuthenticateWebhook(env("AUTH_REGISTRY")) else { return 401 }
    guard let owner = json.string(json.get(identity, "/consumerId").or(identity)) else { return 503 }
    return response(200, body: owner)
}
''')
    static = argparse.Namespace(**vars(args), opt='0')
    static.source = source
    with registry_gateway(static, snapshot(records), root / 'static', sensitive=(OLD, replay.KEY)) as server:
        assert signed_request(server, 'billing-key', replay.KEY) == (200, b'billing-key')
        assert webhook_request(server, OLD) == (200, OWNER.encode())
        # The HTTP/1 request buffer can reject an oversized message before routing.
        try:
            status, _ = signed_request(server, 'billing-key', replay.KEY, body=b'x' * 16385)
        except (ConnectionResetError, http.client.RemoteDisconnected):
            pass
        else:
            assert status in (401, 413)
        assert signed_request(server, 'billing-key', replay.KEY) == (200, b'billing-key')
    with registry_gateway(static, None, root / 'unbound') as server:
        assert webhook_request(server, OLD)[0] == 401
    compiler = Path(args.server).with_name('rut-compile')
    for method in ('consumerAuthenticateSignedRequest', 'consumerAuthenticateWebhook'):
        source.write_text('route POST "/" { guard let id = ' + method + '(req.path) else { return 401 } return 204 }')
        result = subprocess.run([str(compiler), str(source), '0'], capture_output=True, timeout=30)
        assert result.returncode != 0 and b'compile-time configuration' in result.stderr, result.stderr


def exercise(args, root, store):
    active = root / 'active.json'
    old = [credential('billing-key', OWNER, 'signedRequest', replay.KEY),
           credential('hook-1', OWNER, 'standardWebhook', OLD)]
    new = [credential(replay.NEXT_ID, OWNER, 'signedRequest', replay.NEXT_KEY),
           credential('hook-2', OWNER, 'standardWebhook', NEW)]
    other = credential('hook-3', 'other', 'standardWebhook', ALT)

    def stage(config):
        candidate = root / 'next.json'
        candidate.write_text(json.dumps(config))
        candidate.chmod(0o600)
        candidate.replace(active)

    def wait(message, count):
        deadline = time.monotonic() + 8
        while log.read_text().count(message) < count:
            assert process.poll() is None and time.monotonic() < deadline, log.read_text()
            time.sleep(0.025)

    def publish(config, expected=ACTIVE):
        stage(config)
        count = log.read_text().count(expected)
        process.send_signal(signal.SIGHUP)
        wait(expected, count + 1)

    def send(event, record, **options):
        return replay.exchange(port, event, key=record['secret'], key_id=record['id'], **options)

    if not args.live:
        static_registry(args, root, old)
    stage(snapshot(old))
    with replay.gateway(args, args.source, store, root, live_file=active) as (port, process, log):
        wait(ACTIVE, 1)
        for i in range(2):
            replay.SIGNED = i == 0
            event = 'original-' + str(i)
            assert send(event, new[i]) == 401
            assert send(event, old[i], duplicate=True) == 401
            assert send(event, old[i], timestamp=int(time.time()) - 360) == 401
            assert send(event, old[i], timestamp=int(time.time()) + 360) == 401
            assert send(event, old[i], body=b'binary\x00payload', split=True) == 204
            assert send('empty-' + str(i), old[i], h2=True, body=b'') == 204

        publish(snapshot(new + old + [other]))
        for i in range(2):
            replay.SIGNED = i == 0
            assert send('original-' + str(i), new[i], body=b'binary\x00payload', h2=True) == 409
            with ThreadPoolExecutor(max_workers=2) as workers:
                jobs = [workers.submit(send, 'race-' + str(i), record, h2=j == 1)
                        for j, record in enumerate((old[i], new[i]))]
                assert sorted(job.result() for job in jobs) == [204, 409]
        assert send('foreign', other) == 403
        assert multiple_signatures(port, 'ambiguous', [NEW, ALT]) == 401
        assert multiple_signatures(port, 'overlap', [NEW, OLD]) == 204
        for invalid in ([new[0], dict(new[1], secret=replay.NEXT_KEY)],
                        [dict(new[0], id='bad,key')],
                        [dict(id='hash', method='signedRequest', consumerId=OWNER, enabled=True,
                              secretSha256=hashlib.sha256(b'x').hexdigest())],
                        [credential(str(i), OWNER, 'standardWebhook', 'secret-' + str(i))
                         for i in range(9)]):
            publish(snapshot(invalid), REJECTED)
        assert send('retained', old[1]) == 204
        publish(snapshot(new))
        for i in range(2):
            replay.SIGNED = i == 0
            assert send('retired-' + str(i), old[i], h2=True) == 401
            assert send('retired-' + str(i), new[i]) == 204
        publish(snapshot(new, enabled=False))
        assert send('disabled', new[1]) == 401
        publish(snapshot([dict(new[1], expiresAt=int(time.time()) - 1)]))
        assert send('expired', new[1]) == 401
        publish(snapshot(new))
        if not args.live:
            with store.lock:
                store.mode = 'aof-no-replica'
            assert send('uncertain', new[1]) == 503
            with store.lock:
                store.mode = 'aof-held'
            assert send('disconnect', new[1], abort_when=store.barrier_entered) is None
            publish(snapshot(old))
            store.release_barrier.set()
            with store.lock:
                store.mode = 'normal'
            assert send('disconnect', old[1]) == 409
    for secret in (OLD, NEW, ALT, replay.KEY, replay.NEXT_KEY):
        assert secret not in log.read_text()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--testdata', required=True)
    parser.add_argument('--backend', choices=('epoll', 'io_uring'), required=True)
    parser.add_argument('--live', action='store_true')
    args = parser.parse_args()
    args.tls = True
    with tempfile.TemporaryDirectory(prefix='rut-live-signers-') as tmp:
        if args.live:
            if not shutil.which('docker') or subprocess.run(
                    ['docker', 'info', '--format', '{{.ServerVersion}}'],
                    capture_output=True, timeout=15).returncode:
                return 77
            with replicated_stores(args) as node:
                primary = node()
                replica = node(primary)
                exercise(args, Path(tmp), primary)
                assert replica.command(b'GET', key('retained')) == b'claimed'
        else:
            store = replay.Store(Path(args.testdata), True, durable=True, replicated=True)
            try:
                exercise(args, Path(tmp), store)
            finally:
                store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
