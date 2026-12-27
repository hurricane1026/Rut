#!/usr/bin/env python3
"""Exercise the bounded Ingress translation and real data-plane routing."""
import argparse
import copy
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import threading

from auth_h2_fixture import request


class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.server.label + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--cli', required=True)
    parser.add_argument('--backend', required=True)
    args = parser.parse_args()
    peers = []
    try:
        for label in ('main', 'admin'):
            peer = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Backend)
            peer.label = label
            threading.Thread(target=peer.serve_forever, daemon=True).start()
            peers.append(peer)
        paths = [{'path': path, 'pathType': 'Prefix', 'backend': {'service': {
            'name': label, 'port': {'number': 80}}}}
            for label, path in (('main', '/api'), ('admin', '/api/admin'))]
        ingress = {'apiVersion': 'networking.k8s.io/v1', 'kind': 'Ingress',
                   'metadata': {'name': 'orders', 'namespace': 'demo'},
                   'spec': {'ingressClassName': 'rut', 'rules': [{'http': {'paths': paths}}]}}
        table = {'version': 1, 'backends': [
            {'namespace': 'demo', 'service': label, 'port': 80, 'address': '127.0.0.1',
             'targetPort': peer.server_port} for label, peer in zip(('main', 'admin'), peers)]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'generated.rut'
            ingress_file, table_file = root / 'ingress.json', root / 'backends.json'
            table_file.write_text(json.dumps(table))
            command = [sys.executable, args.cli, '--ingress', str(ingress_file), '--backends',
                       str(table_file), '--class-name', 'rut', '--namespace', 'demo']

            def render(obj, ok=True):
                ingress_file.write_text(json.dumps(obj))
                result = subprocess.run(command, capture_output=True)
                assert (result.returncode == 0) == ok, result.stderr
                if not ok:
                    assert not result.stdout
                return result.stdout

            output = render(ingress)
            reversed_input = copy.deepcopy(ingress)
            reversed_input['spec']['rules'][0]['http']['paths'].reverse()
            assert render(reversed_input) == output
            for mutate in ('host', 'tls', 'annotations', 'class', 'exact', 'duplicate', 'named', 'badpath'):
                bad = copy.deepcopy(ingress)
                if mutate == 'host':
                    bad['spec']['rules'][0]['host'] = 'example.org'
                elif mutate == 'tls':
                    bad['spec']['tls'] = []
                elif mutate == 'annotations':
                    bad['metadata']['annotations'] = {}
                elif mutate == 'class':
                    bad['spec']['ingressClassName'] = 'other'
                elif mutate == 'exact':
                    bad['spec']['rules'][0]['http']['paths'][0]['pathType'] = 'Exact'
                elif mutate == 'duplicate':
                    bad['spec']['rules'][0]['http']['paths'].append(paths[0])
                elif mutate == 'named':
                    bad['spec']['rules'][0]['http']['paths'][0]['backend']['service']['port'] = {'name': 'http'}
                else:
                    bad['spec']['rules'][0]['http']['paths'][0]['path'] = '/bad"'
                render(bad, False)
            for field, value in (('address', 'localhost'), ('address', '127.0.0.999'),
                                 ('targetPort', 0), ('port', True), ('namespace', 'Other')):
                bad_table = copy.deepcopy(table)
                bad_table['backends'][0][field] = value
                table_file.write_text(json.dumps(bad_table))
                render(ingress, False)
            duplicate_table = copy.deepcopy(table)
            duplicate_table['backends'].append(copy.deepcopy(table['backends'][0]))
            table_file.write_text(json.dumps(duplicate_table))
            render(ingress, False)
            table_file.write_text(json.dumps(table))
            bad = copy.deepcopy(ingress)
            bad['metadata']['namespace'] = 'other'
            render(bad, False)
            source.write_bytes(output)
            process = subprocess.Popen([
                args.server, '0', str(source), '--backend', args.backend, '--opt', '0',
                '--shards', '1', '--no-pin', '--drain', '0', '--h2'
            ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                buffer = b''
                for _ in range(45):
                    if select.select([process.stdout], [], [], 1)[0]:
                        buffer += os.read(process.stdout.fileno(), 4096)
                        match = re.search(rb'Listening on port (\d+) with', buffer)
                        if match:
                            port = int(match.group(1))
                            break
                    if process.poll() is not None:
                        raise RuntimeError(buffer.decode(errors='replace'))
                else:
                    raise RuntimeError('startup timed out')
                for path, label in (('/api', 'main'), ('/api/x', 'main'),
                                    ('/api/admin', 'admin'), ('/api/admin/x?a=b', 'admin'),
                                    ('/apifoo', None), ('/API', None)):
                    for method in ('GET', 'POST'):
                        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                        try:
                            conn.request(method, path)
                            response = conn.getresponse()
                            result = response.status, response.read()
                        finally:
                            conn.close()
                        h2 = request(port, path, [], b'', method)
                        if label is None:
                            assert result[0] == h2[0] == 404
                        else:
                            assert result == h2 == (200, (label + path).encode())
            finally:
                process.terminate()
                process.wait(timeout=5)
        print('Ingress translation and H1/H2 routing passed')
    finally:
        for peer in peers:
            peer.shutdown()
            peer.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
