#!/usr/bin/env python3
"""Exercise a Kafka single-broker endpoint through the TCP proxy."""
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def i16(value): return struct.pack('>h', value)
def i32(value): return struct.pack('>i', value)
def string(value):
    value = value.encode('ascii')
    return i16(len(value)) + value

def frame(payload): return i32(len(payload)) + payload

def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError('truncated Kafka frame')
        data.extend(chunk)
    return bytes(data)

def read_frame(sock):
    size = struct.unpack('>i', read_exact(sock, 4))[0]
    assert 0 <= size <= 2_000_000
    return read_exact(sock, size)

def request(api, version, correlation, body=b''):
    return frame(i16(api) + i16(version) + i32(correlation) + string('rut-test') + body)

def versions(correlation):
    return frame(i32(correlation) + i16(0) + i32(2) + i16(18) + i16(0) + i16(0) +
                 i16(3) + i16(0) + i16(4))

def metadata(correlation, port):
    broker = i32(1) + string('127.0.0.1') + i32(port) + i16(-1)
    partition = i16(0) + i32(0) + i32(1) + i32(1) + i32(1) + i32(1) + i32(1)
    topic = i16(0) + string('fixture') + b'\x00' + i32(1) + partition
    return frame(i32(correlation) + i32(0) + i32(1) + broker + i16(-1) + i32(1) +
                 i32(1) + topic)

def send_fragmented(sock, value):
    for index in range(0, len(value), 7):
        sock.sendall(value[index:index + 7])

def start_proxy(binary, backend, upstream, log):
    proc = subprocess.Popen([binary, '--tcp-proxy', '127.0.0.1:0',
                             f'127.0.0.1:{upstream}', '--backend', backend],
                            stdout=log, stderr=log)
    until = time.monotonic() + 30
    while time.monotonic() < until:
        log.flush()
        text = Path(log.name).read_text()
        if proc.poll() is not None:
            if backend == 'io_uring' and 'io_uring is unavailable' in text:
                return proc, None
            raise AssertionError(text)
        match = re.search(r'TCP proxy listening on 127\.0\.0\.1:(\d+)', text)
        if match:
            return proc, int(match.group(1))
        time.sleep(.05)
    proc.kill()
    proc.wait()
    raise AssertionError('proxy startup timed out')

def stop_proxy(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise AssertionError('proxy shutdown timed out')
    assert proc.returncode == 0, proc.returncode

def wait_for_broker(probe, clock=time.monotonic, sleep=time.sleep):
    deadline = clock() + 120
    diagnostic = 'readiness probe did not complete'
    while True:
        remaining = deadline - clock()
        if remaining <= 0:
            raise AssertionError('broker readiness failed: ' + diagnostic)
        try:
            result = probe(timeout=min(15, remaining))
        except subprocess.TimeoutExpired as exc:
            detail = exc.stderr or exc.output
            diagnostic = (detail.decode(errors='replace') if isinstance(detail, bytes)
                          else detail) or f'readiness probe timed out after {min(15, remaining):.1f}s'
        else:
            if result.returncode == 0 and re.search(r'\(id: 1\s+rack:', result.stdout):
                return result
            diagnostic = result.stderr or result.stdout or f'readiness probe exited {result.returncode}'
        remaining = deadline - clock()
        if remaining <= 0:
            raise AssertionError('broker readiness failed: ' + diagnostic)
        sleep(min(1, remaining))

def mock(binary, backend):
    with socket.socket() as broker, tempfile.NamedTemporaryFile(mode='w+') as log:
        broker.bind(('127.0.0.1', 0))
        broker.listen(2)
        broker.settimeout(10)
        proc, port = start_proxy(binary, backend, broker.getsockname()[1], log)
        if port is None: return 77
        errors = []
        expected_a = request(18, 0, 101)
        expected_m = request(3, 4, 202, i32(1) + string('fixture') + b'\x00')
        expected_b = request(18, 0, 303)
        def serve():
            try:
                with broker.accept()[0] as conn:
                    conn.settimeout(10)
                    assert frame(read_frame(conn)) == expected_a
                    send_fragmented(conn, versions(101))
                    assert frame(read_frame(conn)) == expected_m
                    send_fragmented(conn, metadata(202, port))
                with broker.accept()[0] as conn:
                    conn.settimeout(10)
                    assert frame(read_frame(conn)) == expected_b
                    send_fragmented(conn, versions(303))
            except BaseException as exc:
                errors.append(exc)
        worker = threading.Thread(target=serve)
        worker.start()
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=10) as client:
                send_fragmented(client, expected_a)
                assert frame(read_frame(client)) == versions(101)
                send_fragmented(client, expected_m)
                reply = read_frame(client)
                assert frame(reply) == metadata(202, port)
                pos = 4 + 4 + 4 + 4
                host_len = struct.unpack_from('>h', reply, pos)[0]
                pos += 2
                host = reply[pos:pos + host_len].decode('ascii')
                pos += host_len
                advertised = struct.unpack_from('>i', reply, pos)[0]
                assert host == '127.0.0.1' and advertised == port
            with socket.create_connection((host, advertised), timeout=10) as client:
                send_fragmented(client, expected_b)
                assert frame(read_frame(client)) == versions(303)
            worker.join(15)
            assert not worker.is_alive() and not errors, errors
        finally:
            stop_proxy(proc)
            worker.join(12)
        return 0

def live(binary, backend):
    docker = shutil.which('docker')
    if not docker:
        return 77
    image = subprocess.run([docker, 'image', 'inspect', 'apache/kafka:4.0.0'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    if image.returncode:
        return 77
    reservations = []
    for _ in range(3):
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        reservations.append(sock)
    broker, internal, controller = [s.getsockname()[1] for s in reservations]
    name = 'rut-kafka-' + secrets.token_hex(8)
    created = False
    with tempfile.NamedTemporaryFile(mode='w+') as log:
        proc = None
        port = None
        try:
            proc, port = start_proxy(binary, backend, broker, log)
            if port is None:
                return 77
            for sock in reservations:
                sock.close()
            env = {
                'KAFKA_NODE_ID': '1', 'KAFKA_PROCESS_ROLES': 'broker,controller',
                'KAFKA_CONTROLLER_QUORUM_VOTERS': f'1@127.0.0.1:{controller}',
                'KAFKA_CONTROLLER_LISTENER_NAMES': 'CONTROLLER',
                'KAFKA_INTER_BROKER_LISTENER_NAME': 'INTERNAL',
                'KAFKA_LISTENERS': f'INTERNAL://127.0.0.1:{internal},EXTERNAL://127.0.0.1:{broker},CONTROLLER://127.0.0.1:{controller}',
                'KAFKA_ADVERTISED_LISTENERS': f'INTERNAL://127.0.0.1:{internal},EXTERNAL://127.0.0.1:{port}',
                'KAFKA_LISTENER_SECURITY_PROTOCOL_MAP': 'INTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT,EXTERNAL:PLAINTEXT',
                'KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR': '1',
                'KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS': '0',
            }
            command = [docker, 'run', '-d', '--pull=never', '--network', 'host', '--name', name,
                       '--label', f'rut.kafka.fixture={name}']
            for key, value in env.items():
                command.extend(['-e', f'{key}={value}'])
            command.append('apache/kafka:4.0.0')
            result = subprocess.run(command, capture_output=True, text=True, timeout=40)
            assert result.returncode == 0, result.stderr
            created = True
            base = [docker, 'exec', '-i', name, '/opt/kafka/bin/']
            endpoint = f'127.0.0.1:{port}'
            def cli(script, args, data=None, timeout=30):
                return subprocess.run(base[:-1] + [base[-1] + script] + args, input=data,
                                      text=True, capture_output=True, timeout=timeout)
            versions_result = wait_for_broker(
                lambda timeout: cli('kafka-broker-api-versions.sh', ['--bootstrap-server', endpoint],
                                    timeout=timeout))
            output = versions_result.stdout
            assert re.search(rf'127\.0\.0\.1:{port}\s+\(id: 1\b', output), output
            assert f'127.0.0.1:{broker} ' not in output and f'127.0.0.1:{internal} ' not in output
            topic = 'rut-' + secrets.token_hex(8)
            created_topic = cli('kafka-topics.sh', ['--bootstrap-server', endpoint, '--create',
                                '--topic', topic, '--partitions', '1', '--replication-factor', '1'])
            assert created_topic.returncode == 0, created_topic.stderr
            messages = ['marker-' + secrets.token_hex(16), 'large-' + secrets.token_hex(9000)]
            produced = cli('kafka-console-producer.sh', ['--bootstrap-server', endpoint, '--topic', topic,
                           '--producer-property', 'acks=all', '--producer-property', 'compression.type=none'],
                           '\n'.join(messages) + '\n', 60)
            assert produced.returncode == 0, produced.stderr
            consumed = cli('kafka-console-consumer.sh', ['--bootstrap-server', endpoint, '--topic', topic,
                           '--partition', '0', '--offset', 'earliest', '--max-messages', '2',
                           '--timeout-ms', '20000'], timeout=50)
            assert consumed.returncode == 0, consumed.stderr
            assert consumed.stdout.splitlines() == messages
        finally:
            for sock in reservations:
                sock.close()
            if not created:
                check = subprocess.run([docker, 'inspect', '--format',
                                        '{{index .Config.Labels "rut.kafka.fixture"}}', name],
                                       capture_output=True, text=True, timeout=15)
                created = check.returncode == 0 and check.stdout.strip() == name
            if created:
                subprocess.run([docker, 'rm', '-f', name], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30)
            if proc is not None and port is not None:
                stop_proxy(proc)
    return 0


if __name__ == '__main__':
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != '--live'):
        raise SystemExit('usage: test_kafka_proxy.py RUT BACKEND [--live]')
    sys.exit(live(sys.argv[1], sys.argv[2]) if len(sys.argv) == 4 else mock(sys.argv[1], sys.argv[2]))
