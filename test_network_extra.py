# ارسال یک ایمیل شامل سه فایل
# فایل اول خالی با اندازه صفر
# فایل دوم متنی
# فایل سوم باینری
# دریافت هر سه فایل با FETCH
# بررسی ترتیب، اندازه و SHA-256 فایل‌ها
# از توابع موجود در wire.py و client.py استفاده کند.


import socketserver
import threading
import unittest
import nameserver as dns
import unittest
from wire import attachments


class AttachmentValidationTests(unittest.TestCase):

    def test_negative_size(self):
        with self.assertRaises(ValueError):
            attachments([{
                "name": "file.txt",
                "size": -1,
                "sha256": "a" * 64
            }])

    def test_invalid_hash(self):
        with self.assertRaises(ValueError):
            attachments([{
                "name": "file.txt",
                "size": 10,
                "sha256": "invalid"
            }])

    def test_invalid_filename(self):
        with self.assertRaises(ValueError):
            attachments([{
                "name": "../file.txt",
                "size": 10,
                "sha256": "a" * 64
            }])


class NetworkTests(unittest.TestCase):
    def test_dns_log_names(self):
        with socketserver.UDPServer(('127.0.0.1', 0), dns.Handler) as server:
            server.records = dns.load('zones.txt')
            worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                with self.assertLogs(level='INFO') as captured:
                    resolver = dns.Resolver(server.server_address)
                    self.assertEqual(resolver.resolve('b.test'), '10.0.0.3')
            finally:
                server.shutdown()
        output = '\n'.join(captured.output)
        self.assertIn('b.test type=MX', output)
        self.assertIn('mail.b.test type=A', output)

    def test_cache_cleanup(self):
        import time
        from concurrent.futures import ThreadPoolExecutor

        resolver = dns.Resolver(('127.0.0.1', 0))
        now = time.monotonic()
        resolver.cache[('expired.test', dns.MX)] = (now - 1, 'old.test')
        live = ('mail.b.test', dns.A)
        resolver.cache[live] = (now + 60, '10.0.0.3')
        with ThreadPoolExecutor(max_workers=5) as pool:
            values = list(pool.map(lambda _: resolver.query('MAIL.B.TEST.', dns.A), range(25)))
        self.assertEqual(values, ['10.0.0.3'] * 25)
        self.assertEqual(list(resolver.cache), [live])

    def test_multiple_attachments(self):
        import tempfile
        from contextlib import ExitStack
        from pathlib import Path    
        from client import fetch
        from server import Server
        from wire import compose, metadata, request

        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))

            def serve(service):
                stack.enter_context(service)
                worker = threading.Thread(target=service.serve_forever, args=(0.03,), daemon=True)
                worker.start()
                stack.callback(service.shutdown)
                return service.server_address

            zone = root / 'test-zone.txt'
            zone.write_text('b.test MX 30 10 mail.b.test\nmail.b.test A 30 127.0.0.1\n')
            ns = socketserver.UDPServer(('127.0.0.1', 0), dns.Handler)
            ns.records = dns.load(zone)
            ns_addr = serve(ns)
            bind = ('127.0.0.1', 0)
            dest = serve(Server(bind, 'b.test', root / 'b', ns_addr))
            src = serve(Server(bind, 'a.test', root / 'a', ns_addr, relay_port=dest[1]))

            def login(addr, user):
                import socket
                sock = stack.enter_context(socket.create_connection(addr, timeout=15))
                for op in ('REGISTER', 'LOGIN'):
                    reply = request(sock, dict(type=op, user=user, password='demo'))
                    self.assertEqual(reply['code'], 200)
                return sock

            a, b = login(src, 'alice'), login(dest, 'bob')
            paths = [root / n for n in ('empty.txt', 'note.txt', 'data.bin')]
            contents = [b'', 'سلام'.encode(), bytes(range(256)) * 300]
            for path, data in zip(paths, contents):
                path.write_bytes(data)
            mail = compose('bob@b.test', 'Files', 'Three files', paths)
            self.assertEqual(request(a, mail, paths)['code'], 200)
            result = fetch(b, mail['msg_id'], root / 'out')
            self.assertEqual(result['code'], 200)
            self.assertEqual(result['mail']['attachments'], mail['attachments'])
            folder = Path(result['saved'])
            self.assertEqual(len(list(folder.iterdir())), 3)
            for i, path in enumerate(paths):
                saved = folder / f'{i}_{path.name}'
                self.assertEqual(saved.read_bytes(), contents[i])
                self.assertEqual(metadata(saved)['sha256'], metadata(path)['sha256'])
            self.assertIs(request(b, dict(type='LIST'))['messages'][0]['read'], True)
