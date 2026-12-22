import hashlib
import hmac
import json
import logging
import math
import os
import shutil
import socket
import socketserver
import sqlite3
import struct
import tempfile
import uuid
from contextlib import closing
from pathlib import Path

from nameserver import domain, Resolver, Missing
from wire import attachments, BadLength, download, frame, receive, request, transmit

ALLOWED = {'guest': {'REGISTER', 'LOGIN', 'HELLO'},
           'user': {'SEND', 'LIST', 'FETCH', 'DELETE'}, 'server': {'RELAY'}}
KNOWN = {'QUIT'}.union(*ALLOWED.values())
ERRORS = {400: 'Invalid request', 401: 'Invalid credentials', 403: 'Forbidden',
          404: 'Mail not found', 409: 'Duplicate username or conflicting message ID',
          451: 'Temporary failure', 550: 'Recipient not found'}


def field(obj, key, empty=False):
    value = obj.get(key)
    if not isinstance(value, str) or not empty and not value:
        raise ValueError
    return value


def user(value):
    if not value or '@' in value or any(c.isspace() for c in value):
        raise ValueError
    return value


def address(value):
    local, host = value.split('@')
    return user(local), domain(host)


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, bind, host, folder, dns, relay_port=2525):
        self.idle_timeout = float(os.getenv('IDLE_TIMEOUT', '300'))

        if not math.isfinite(self.idle_timeout) or not 0 < self.idle_timeout <= 2147483:
            raise ValueError(
                'IDLE_TIMEOUT must be positive and at most 2147483 seconds'
            )

        self.domain = domain(host)        
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.database = self.folder / 'mail.db'
        self.resolver = Resolver(dns)
        self.relay_port = relay_port
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS accounts(
                    name TEXT PRIMARY KEY, salt BLOB, digest BLOB);
                CREATE TABLE IF NOT EXISTS mails(
                    id TEXT PRIMARY KEY, recipient TEXT, payload TEXT,
                    seen INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0);
                CREATE INDEX IF NOT EXISTS inbox ON mails(recipient,deleted);
            """)
        super().__init__(bind, Session)


class Session(socketserver.BaseRequestHandler):
    def setup(self):
        super().setup()
        # These must be per-connection, not shared between handler instances.
        self.role = 'guest'
        self.identity = None
        self.command = 'ERROR'
        self.mid = None

    def reply(self, code, reason='', **extra):
        obj = dict(type=self.command, code=code, **extra)
        if self.mid and self.command in ('SEND', 'RELAY'):
            obj['msg_id'] = self.mid
        if code >= 400:
            obj['message'] = reason or ERRORS[code]
        data = frame(obj)
        logging.info('%s %s %s %s %s %s', self.server.domain, self.identity,
                     self.command, self.mid, code, obj.get('message', ''))
        self.request.sendall(data)

    def handle(self):
        peer = self.client_address
        logging.info('Connected %s:%s', *peer)
        self.request.settimeout(self.server.idle_timeout)        
        try:
            with closing(sqlite3.connect(self.server.database)) as self.db:
                while True:
                    self.command, self.mid = 'ERROR', None
                    try:
                        q = receive(self.request)
                        op = field(q, 'type')
                        if op not in KNOWN:
                            self.reply(400)
                            continue
                        self.command = op
                        if op == 'QUIT':
                            self.reply(200)
                            return
                        if op not in ALLOWED[self.role]:
                            self.reply(403)
                            continue
                        self.process(q)
                    except BadLength as exc:
                        self.reply(400, str(exc))
                        return
                    except (ValueError, RecursionError):
                        self.reply(400)
                    except sqlite3.Error:
                        logging.exception('database %s', self.mid)
                        self.reply(451, 'Database unavailable')
        except OSError as exc:
            logging.warning('%s connection closed: %s', getattr(self, 'mid', None), exc)
        finally:
            logging.info('Disconnected %s:%s', *peer)

    def process(self, q):
        op = self.command
        if op == 'HELLO':
            self.identity = domain(field(q, 'domain'))
            self.role = 'server'
            return self.reply(200)
        if op in ('REGISTER', 'LOGIN'):
            name, password = user(field(q, 'user')), field(q, 'password')
            if op == 'REGISTER':
                salt = os.urandom(16)
                digest = password_hash(password, salt)
                with self.db:
                    result = self.db.execute('INSERT OR IGNORE INTO accounts VALUES(?,?,?)',
                                             (name, salt, digest))
                return self.reply(200 if result.rowcount else 409)
            row = self.db.execute('SELECT salt,digest FROM accounts WHERE name=?', (name,)).fetchone()
            if not row or not hmac.compare_digest(password_hash(password, row[0]), row[1]):
                return self.reply(401)
            self.identity, self.role = name, 'user'
            return self.reply(200)
        if op == 'LIST':
            messages = []
            for raw, seen in self.db.execute(
                    'SELECT payload,seen FROM mails WHERE recipient=? AND deleted=0', (self.identity,)):
                mail = json.loads(raw)
                summary = {k: mail[k] for k in ('msg_id', 'from', 'to', 'subject')}
                messages.append(dict(summary, read=bool(seen)))
            return self.reply(200, messages=messages)
        mid = field(q, 'msg_id')
        if str(uuid.UUID(mid)) != mid.lower():
            raise ValueError
        self.mid = mid.lower()
        if op in ('FETCH', 'DELETE'):
            return self.mailbox()
        recipient, dest = address(field(q, 'to'))
        sender = self.identity + '@' + self.server.domain
        if op == 'RELAY':
            sender = field(q, 'from')
            if address(sender)[1] != self.identity:
                return self.reply(403)
            if dest != self.server.domain:
                return self.reply(550, 'Wrong destination domain')
        items = attachments(q.get('attachments'))
        mail = {'msg_id': mid, 'from': sender, 'to': q['to'],
                'subject': field(q, 'subject', True), 'body': field(q, 'body', True),
                'attachments': items}
        local = dest == self.server.domain
        if local and not self.db.execute('SELECT 1 FROM accounts WHERE name=?', (recipient,)).fetchone():
            return self.reply(550)
        with tempfile.TemporaryDirectory(dir=self.server.folder) as tmp:
            paths = []
            if items:
                self.reply(202)
                paths = download(self.request, items, tmp)
                if paths is None:
                    return self.reply(451, 'SHA-256 mismatch')
            if local:
                code, reason = self.store(recipient, mail, tmp)
            else:
                code, reason = self.relay(dest, mail, paths)
        self.reply(code, reason)

    def mailbox(self):
        where = ' WHERE id=? AND recipient=? AND deleted=0'
        args = self.mid, self.identity
        if self.command == 'DELETE':
            with self.db:
                result = self.db.execute('UPDATE mails SET deleted=1' + where, args)
            return self.reply(200 if result.rowcount else 404)

        row = self.db.execute('SELECT payload FROM mails' + where, args).fetchone()
        if not row:
            return self.reply(404)
        mail = dict(json.loads(row[0]), read=True)
        items = mail['attachments']
        paths = [self.server.folder / self.mid.lower() / str(i) for i in range(len(items))]
        for path, item in zip(paths, items):
            try:
                if not path.is_file() or path.stat().st_size != item['size']:
                    return self.reply(
                        451,
                        'Stored file unavailable'
                    )

                with path.open('rb'):
                    pass

            except OSError:
                return self.reply(
                    451,
                    'Stored file unavailable'
                )

        with self.db:
            changed = self.db.execute(
                'UPDATE mails SET seen=1' + where,
                args
            ).rowcount

        if not changed:
            return self.reply(404)

        self.reply(200, mail=mail)
        transmit(self.request, paths, items)

    def store(self, recipient, mail, tmp):
        raw = json.dumps(mail, ensure_ascii=False)
        success = 250 if self.command == 'RELAY' else 200
        try:
            with self.db:
                # Serialize only the final insert and directory rename, never network I/O.
                self.db.execute('BEGIN IMMEDIATE')
                old = self.db.execute('SELECT payload FROM mails WHERE id=?', (self.mid,)).fetchone()
                if old:
                    return (success if old[0] == raw else 409), ''
                if mail['attachments']:
                    target = self.server.folder / self.mid.lower()
                    if target.exists():  # orphan left by interrupted transaction
                        shutil.rmtree(target)
                    os.replace(tmp, target)
                self.db.execute('INSERT INTO mails(id,recipient,payload) VALUES(?,?,?)',
                                (self.mid, recipient, raw))
            return success, ''
        except OSError as exc:
            logging.error('storage %s %s', self.mid, exc)
            return 451, 'File storage failed'

    def relay(self, dest, mail, paths):
        try:
            ip = self.server.resolver.resolve(dest)
            with socket.create_connection((ip, self.server.relay_port), timeout=10) as sock:
                hello = request(sock, dict(type='HELLO', domain=self.server.domain))
                if hello['code'] != 200:
                    return 451, 'Destination rejected HELLO'
                reply = request(sock, dict(type='RELAY', **mail), paths)
                if reply['code'] == 250 and reply.get('msg_id') == self.mid:
                    return 200, ''
                if reply['code'] in ERRORS:
                    return reply['code'], reply.get('message', '')
                return 451, 'Unexpected relay response'
        except Missing as exc:
            return 550, str(exc)
        except (OSError, ValueError, IndexError, struct.error) as exc:
            return 451, f'DNS or relay failed: {exc}'


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    with Server((os.getenv('BIND', '0.0.0.0'), int(os.getenv('PORT', 2525))),
                os.environ['DOMAIN'], os.getenv('DATA', 'data'),
                (os.environ['NAME_SERVER'], int(os.getenv('DNS_PORT', 53)))) as server:
        server.serve_forever()
