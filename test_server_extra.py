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