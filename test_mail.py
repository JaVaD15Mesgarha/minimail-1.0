import concurrent.futures
import logging
import os
import socket
import socketserver
import struct
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from pathlib import Path

import bench
import nameserver as dns
from server import Server
from wire import compose, frame, receive, request


def start(service):
    threading.Thread(target=service.serve_forever, args=(0.05,), daemon=True).start()
    return service


def stop(service):
    service.shutdown()
    service.server_close()


class TestMail(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        zone = self.root / 'zones.txt'
        zone.write_text(Path('zones.txt').read_text().replace('10.0.0.', '127.0.0.').replace(' 30 ', ' 1 '))
        self.ns = socketserver.UDPServer(('127.0.0.5', 53 if os.getenv('LOCAL_REF') else 0), dns.Handler)
        self.ns.records = dns.load(zone)
        start(self.ns)
        self.stack.callback(stop, self.ns)
        self.servers = {}
        for name in 'ab':
            self.launch(name)
            self.stack.callback(self.off, name)
        self.a = bench.login(self.stack, '127.0.0.2', 'alice', 'alice-pass')
        self.b = bench.login(self.stack, '127.0.0.3', 'bob', 'bob-pass')

    def launch(self, name):
        ip = '127.0.0.' + ('2' if name == 'a' else '3')
        self.servers[name] = start(Server((ip, 2525), name+'.test', self.root/name,
                                          self.ns.server_address))

    def off(self, name):
        if name in self.servers:
            stop(self.servers.pop(name))

    def connect(self, n=2):
        return self.stack.enter_context(socket.create_connection(('127.0.0.'+str(n), 2525), 18))

    def call(self, s, expected, op, **kw):
        return bench.check(request(s, dict(type=op, **kw)), expected)

    def test_local(self):
        s = self.connect()
        self.call(s, 403, 'LIST')
        self.call(s, 400, 'CUSTOM')
        self.call(s, 400, 'REGISTER', user='a')
        self.call(s, 401, 'LOGIN', user='alice', password='wrong')
        other = bench.login(self.stack, '127.0.0.2', 'eve', 'pw')
        self.call(other, 403, 'LOGIN')
        msg = compose('eve@a.test', 'موضوع', 'متن', [])
        msg['from'] = 'fake@a.test'
        bench.check(request(self.a, msg), 200)
        mid = msg['msg_id']
        for op in ('FETCH', 'DELETE'):
            self.call(self.a, 404, op, msg_id=mid)
        self.assertIs(self.call(other, 200, 'LIST')['messages'][0]['read'], False)
        self.assertEqual(self.call(other, 200, 'FETCH', msg_id=mid)['mail']['from'], 'alice@a.test')
        for sock in (s, other, self.a):
            self.call(sock, 200, 'QUIT')
        self.off('a')
        self.launch('a')
        other = bench.login(self.stack, '127.0.0.2', 'eve', 'pw')
        self.assertIs(self.call(other, 200, 'LIST')['messages'][0]['read'], True)
        self.call(other, 200, 'DELETE', msg_id=mid)
        self.call(other, 404, 'FETCH', msg_id=mid)
        a = bench.login(self.stack, '127.0.0.2', 'alice', 'alice-pass')
        bench.check(request(a, msg), 200)
        self.assertFalse(self.call(other, 200, 'LIST')['messages'])

    def test_frames(self):
        s = self.connect()
        packet = frame(dict(type='LIST'))
        for chunk in (packet[:2], packet[2:6], packet[6:]):
            s.sendall(chunk)
            time.sleep(.02)
        self.assertEqual(receive(s)['code'], 403)
        s.sendall(packet * 2)
        self.assertEqual([receive(s)['code'] for _ in range(2)], [403, 403])
        s.sendall(struct.pack('!I', 0))
        self.assertEqual(receive(s)['code'], 400)
        self.assertEqual(s.recv(1), b'')
        barrier = threading.Barrier(5)

        def worker(i):
            with socket.create_connection(('127.0.0.2', 2525), 10) as sock:
                barrier.wait(timeout=5)
                self.call(sock, 200, 'LOGIN', user='alice', password='alice-pass')
                return self.call(sock, 200, 'LIST')['code']

        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            results = list(pool.map(worker, range(5)))
            print('Concurrent clients', results)
            self.assertEqual(results, [200]*5)

    def test_relay(self):
        msg = compose('bob@b.test', '', '', [])
        s = self.connect(3)
        relay = dict(msg, type='RELAY', **{'from': 'alice@a.test'})
        bench.check(request(s, relay), 403)
        self.call(s, 200, 'HELLO', domain='x.test')
        bench.check(request(s, relay), 403)
        for to in ('x@b.test', 'x@missing.test', 'x@mail.b.test'):
            bench.check(request(self.a, dict(msg, to=to)), 550)
        self.b.close()
        self.off('b')
        bench.check(request(self.a, msg), 451)
        self.launch('b')
        b = bench.login(self.stack, '127.0.0.3', 'bob', 'bob-pass')
        for _ in range(2):
            bench.check(request(self.a, msg), 200)
        bench.check(request(self.a, dict(msg, subject='changed')), 409)
        self.assertEqual(len(self.call(b, 200, 'LIST')['messages']), 1)
        resolver = self.servers['a'].resolver
        resolver.resolve('b.test')
        old = resolver.cache.copy()
        time.sleep(1.1)
        resolver.resolve('b.test')
        self.assertNotEqual(old, resolver.cache)

    def test_bad_files(self):
        path = self.root/'bad'
        path.write_bytes(b'bad')
        msg = compose('bob@b.test', '', '', [path, path])
        msg['attachments'][0]['sha256'] = '0'*64
        bench.check(request(self.a, msg, [path, path]), 451)
        self.call(self.a, 200, 'LIST')
        for wait in (False, True):
            peer = self.connect(3)
            self.call(peer, 200, 'HELLO', domain='a.test')
            peer.sendall(frame(dict(msg, type='RELAY', **{'from': 'alice@a.test'})))
            self.assertEqual(receive(peer)['code'], 202)
            peer.sendall(b'b')
            if wait:
                self.assertEqual(peer.recv(1), b'')
            peer.close()
        time.sleep(.2)
        self.assertFalse(self.call(self.b, 200, 'LIST')['messages'])
        self.assertFalse([p for p in (self.root/'b').iterdir() if p.is_dir()])

    def test_dns_timeout(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind(('127.0.0.1', 0))
            self.servers['a'].resolver.address = silent.getsockname()
            msg = compose('bob@b.test', '', '', [])
            bench.check(request(self.a, msg), 451)
            silent.settimeout(.2)
            for _ in range(4):
                silent.recv(512)
            with self.assertRaises(TimeoutError):
                silent.recv(512)

    def test_interrupted(self):
        path = self.root/'test.bin'
        path.write_bytes(b'x'*1048576)
        msg = compose('bob@b.test', '', '', [path])
        self.a.sendall(frame(msg))
        self.assertEqual(receive(self.a)['code'], 202)
        self.a.sendall(b'x')
        self.a.close()
        time.sleep(.2)
        self.assertFalse([p for p in (self.root/'a').iterdir() if p.is_dir()])
        self.assertFalse(self.call(self.b, 200, 'LIST')['messages'])

        class Disconnect(socketserver.BaseRequestHandler):
            def handle(self):
                receive(self.request)
                self.request.sendall(frame(dict(type='HELLO', code=200)))
                q = receive(self.request)
                self.request.sendall(frame(dict(type='RELAY', code=202, msg_id=q['msg_id'])))
                self.request.recv(100)

        fake = start(socketserver.TCPServer(('127.0.0.3', 0), Disconnect))
        self.stack.callback(stop, fake)
        self.servers['a'].relay_port = fake.server_address[1]
        a = bench.login(self.stack, '127.0.0.2', 'alice', 'alice-pass')
        bench.check(request(a, msg, [path]), 451)
        self.assertFalse(self.call(self.b, 200, 'LIST')['messages'])

    def test_transfer(self):
        bench.run('loopback', '127.0.0.', os.getenv('CSV', self.root/'results.csv'))
        if os.getenv('LOCAL_REF'):
            bench.run('loopback-reference', '127.0.0.', os.environ['CSV'])


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    unittest.main(verbosity=2)
