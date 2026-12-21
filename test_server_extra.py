import concurrent.futures
import os
import socket
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from server import Server
from wire import compose, request


class ServerTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(
            tempfile.TemporaryDirectory()
        ))
        self.server = Server(
            ('127.0.0.1', 0),
            'a.test',
            self.root,
            ('127.0.0.1', 53)
        )
        self.server.daemon_threads = False
        stack.callback(self.server.server_close)

        thread = threading.Thread(
            target=self.server.serve_forever,
            args=(0.03,),
            daemon=True
        )
        thread.start()
        stack.callback(self.server.shutdown)

    def connect(self):
        return socket.create_connection(
            self.server.server_address,
            timeout=10
        )

    def test_connection_logging(self):
        for graceful in (True, False):
            with self.assertLogs(level='INFO') as captured:
                with self.connect() as sock:
                    host, port = sock.getsockname()

                    if graceful:
                        self.assertEqual(
                            request(sock, {'type': 'QUIT'})['code'],
                            200
                        )
                    else:
                        sock.shutdown(socket.SHUT_WR)

                    self.assertEqual(sock.recv(1), b'')

            log = '\n'.join(captured.output)
            self.assertIn(f'Connected {host}:{port}', log)
            self.assertIn(f'Disconnected {host}:{port}', log)
                def test_idle_timeout(self):
        with patch.dict(os.environ, IDLE_TIMEOUT='0.15'):
            with Server(
                ('127.0.0.1', 0),
                'a.test',
                self.root,
                ('127.0.0.1', 53)
            ) as srv:
                thread = threading.Thread(
                    target=srv.serve_forever,
                    args=(0.02,),
                    daemon=True
                )
                thread.start()

                try:
                    with socket.create_connection(
                        srv.server_address,
                        timeout=3
                    ) as sock:
                        self.assertEqual(sock.recv(1), b'')
                finally:
                    srv.shutdown()

        for invalid in ('0', '-1', 'inf', 'nan', 'oops'):
            with patch.dict(os.environ, IDLE_TIMEOUT=invalid), self.assertRaises(ValueError):
                Server(
                    ('127.0.0.1', 0),
                    'a.test',
                    self.root,
                    ('127.0.0.1', 53)
                )
                    def test_missing_attachment_keeps_mail_unread(self):
        from client import fetch

        file = self.root / 'sample.bin'
        file.write_bytes(b'abc')

        with self.connect() as sock:
            for op in ('REGISTER', 'LOGIN'):
                reply = request(
                    sock,
                    dict(type=op, user='eve', password='demo')
                )
                self.assertEqual(reply['code'], 200)

            mail = compose(
                'eve@a.test',
                'test',
                'body',
                [file]
            )

            self.assertEqual(
                request(sock, mail, [file])['code'],
                200
            )

            mid = mail['msg_id']
            stored = self.root / mid / '0'
            backup = stored.rename(
                stored.with_name('backup')
            )

            self.assertEqual(
                fetch(sock, mid, self.root / 'out')['code'],
                451
            )

            self.assertIs(
                request(sock, dict(type='LIST'))['messages'][0]['read'],
                False
            )

            backup.rename(stored)

            self.assertEqual(
                fetch(sock, mid, self.root / 'out')['code'],
                200
            )

            self.assertIs(
                request(sock, dict(type='LIST'))['messages'][0]['read'],
                True
            )
                def test_duplicate_registration_race(self):
        barrier = threading.Barrier(5, timeout=10)

        def register(_):
            with self.connect() as sock:
                barrier.wait()

                return request(
                    sock,
                    dict(
                        type='REGISTER',
                        user='shared',
                        password='demo'
                    )
                )['code']

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=5
        ) as pool:
            codes = list(pool.map(register, range(5)))

        self.assertCountEqual(
            codes,
            [200, 409, 409, 409, 409]
        )

        with self.connect() as sock:
            login = request(
                sock,
                dict(
                    type='LOGIN',
                    user='shared',
                    password='demo'
                )
            )

            self.assertEqual(login['code'], 200)