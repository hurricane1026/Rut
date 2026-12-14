#!/usr/bin/env python3
"""Independent LDAPv3 group search on a TLS connection authenticated by Bind."""
import argparse
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import tempfile
import threading

from test_ldaps_login import (BASE, Directory, cancel_h2, checked_gateway, directory,
                              read_frame, take, tlv)

GROUP = 'cn=readers,ou=groups,dc=example,dc=test'


def message(operation, data, ident=2):
    return tlv(0x30, tlv(2, bytes([ident])) + tlv(operation, data))


def done(code=0, ident=2):
    return message(0x65, tlv(10, bytes([code])) + tlv(4, b'') + tlv(4, b''), ident)


class GroupDirectory(Directory):
    def bound(self, peer, dn):
        self.server.bound_count += 1
        mode = self.server.mode
        raw = read_frame(peer)
        ident, fields = take(raw, 2)
        request, tail = take(fields, 0x63)
        assert ident == b'\x02' and not tail
        base, request = take(request, 4)
        assert base == self.server.group
        for tag, value in ((10, 0), (10, 0), (2, 1), (2, 1), (1, 0)):
            field, request = take(request, tag)
            assert field == bytes([value])
        equality, request = take(request, 0xa3)
        attribute, equality = take(equality, 4)
        target, rest = take(equality, 4)
        assert attribute == b'member' and target == dn and not rest
        selection, request = take(request, 0x30)
        assert not request and selection == tlv(4, b'1.1')
        self.server.search_count += 1

        name = b'cn=different,' + BASE.encode() if mode == 'wrong-group' else base
        attributes = tlv(4, b'cn') if mode == 'attributes' else b''
        entry = message(0x64, tlv(4, name) + tlv(0x30, attributes), 1 if mode == 'bad-entry-id' else 2)
        if mode == 'none':
            peer.sendall(done())
        elif mode == 'referral':
            peer.sendall(message(0x73, tlv(4, b'ldaps://directory.invalid/')) + done())
        elif mode == 'truncated-entry':
            peer.sendall(entry[:-1])
        elif mode == 'duplicate':
            peer.sendall(entry + entry + done())
        elif mode == 'bad-done-id':
            peer.sendall(entry + done(ident=1))
        elif mode == 'server-error':
            peer.sendall(entry + done(4))
        elif mode == 'denied':
            peer.sendall(done(50))
        elif mode == 'no-done':
            peer.sendall(entry)
        elif mode == 'held':
            peer.sendall(entry)
            self.server.started.set()
            # Do not send Done. Both timeout and stream cancellation must
            # release the bound directory transport without retrying the search.
            if not peer.recv(1):
                self.server.released.set()
        elif mode == 'fragmented':
            for octet in entry + done():
                peer.sendall(bytes([octet]))
        else:
            peer.sendall(entry + done())


def exercise(args, certdir, server, group):
    server.group = group.encode()
    server.mode = ''
    server.bound_count = server.search_count = 0
    server.released = threading.Event()
    context = ssl.create_default_context(cafile=str(certdir / 'localhost_cert.pem'))
    endpoint = dict(address='127.0.0.1', port=server.server_address[1], tls=True,
                    caFile=str(certdir / 'localhost_cert.pem'), serverName='localhost')
    env = dict(os.environ, LDAPS_ENDPOINT=json.dumps(endpoint), LDAPS_BASE_DN=BASE,
               LDAPS_GROUP_DN=group)
    with tempfile.TemporaryDirectory(prefix='rut-ldaps-group-') as tmp:
        root = Path(tmp)
        source = root / args.source.name
        shutil.copy(args.source, source)
        shutil.copytree(args.source.parent / 'clients', root / 'clients')
        with checked_gateway(args, source, env, 'correct') as port:
            shutil.rmtree(root / 'clients')

            def request(mode, expected, password='correct'):
                server.mode = mode
                body = json.dumps(dict(username='alice', password=password, group='cn=ignored'))
                with closing(http.client.HTTPSConnection('localhost', port, context=context, timeout=5)) as conn:
                    conn.request('POST', '/ldap/login', body, {'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    data = response.read()
                    assert response.status == expected, (mode, response.status, expected)
                    assert password.encode() not in data
                    if expected == 200:
                        assert data == b'alice' and response.getheader('Cache-Control') == 'no-store'
                    else:
                        assert b'alice' not in data

            if not group or len(group) > 512:
                before = len(server.calls)
                request('', 503)
                assert len(server.calls) == before
                return
            request('', 401, 'incorrect')
            assert server.bound_count == server.search_count == 0
            request('', 200)
            request('fragmented', 200)
            request('none', 403)
            assert server.bound_count == server.search_count == 3
            if group != GROUP:
                return
            errors = ('wrong-group', 'attributes', 'bad-entry-id', 'bad-done-id',
                      'referral', 'truncated-entry', 'duplicate', 'server-error', 'denied',
                      'no-done', 'held')
            for mode in errors:
                request(mode, 503)
            assert server.released.wait(3)
            server.released.clear()
            server.started.clear()
            server.mode = 'held'
            cancel_h2(port, context, server)
            assert server.released.wait(3)
            request('', 200)
            # Three initial searches, the error cases, two H2 streams and a final H1 login.
            assert server.bound_count == server.search_count == len(errors) + 6


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--testdata', required=True, type=Path)
    parser.add_argument('--backend', required=True, choices=('epoll', 'io_uring'))
    parser.add_argument('--opt', type=int, choices=(0, 2), default=2)
    args = parser.parse_args()
    with directory(args.testdata, GroupDirectory) as server:
        for group in (GROUP, 'cn=' + 'x' * 509, '', 'cn=' + 'x' * 510):
            exercise(args, args.testdata, server, group)
    print('PASS: bound LDAPS group membership', args.backend)


if __name__ == '__main__':
    main()
