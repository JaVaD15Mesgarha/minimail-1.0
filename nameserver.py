import ipaddress
import logging
import os
import re
import secrets
import socket
import socketserver
import struct
import time
from struct import pack, unpack_from
#importing threading for Resolver class]
import threading


A, MX = 1, 15
RECORD_NAMES = {
    A: "A",
    MX: "MX"
}



def domain(name):
    if not isinstance(name, str):
        raise ValueError
    name = name.removesuffix('.').lower()
    if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                  for label in name.split('.')):
        raise ValueError("invalid DNS name")
    return name


def encode(name):
    return b''.join(bytes([len(x)]) + x.encode() for x in domain(name).split('.')) + b'\0'


def decode(data, pos):
    labels, end, seen = [], None, set()
    while pos not in seen:
        seen.add(pos)
        n = data[pos]
        pos += 1
        if not n:
            return '.'.join(labels).lower(), end or pos
        if n >= 192:
            end = end or pos + 1
            pos = (n & 63) * 256 + data[pos]
        elif n <= 63:
            labels.append(data[pos:pos+n].decode('ascii'))
            pos += n
        else:
            raise ValueError
    raise ValueError("compression loop")


def load(path):
    records = {}
    with open(path, encoding='utf8') as file:
        for line in file:
            fields = line.split('#')[0].split()
            if not fields:
                continue
            name, kind, ttl, *values = fields
            kind = {'A': A, 'MX': MX}[kind.upper()]
            if kind == A:
                ip, = values
                raw = ipaddress.IPv4Address(ip).packed
            else:
                pref, host = values
                raw = pack('!H', int(pref)) + encode(host)
            rr = pack('!HHIH', kind, 1, int(ttl), len(raw)) + raw
            records.setdefault(domain(name), {}).setdefault(kind, []).append(rr)
    return records


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            ident, flags, count = unpack_from('!HHH', data)
            if flags & 0x8000 or count != 1:
                return
            name, pos = decode(data, 12)
            kind, cls = unpack_from('!HH', data, pos)
            records = self.server.records.get(name)
            answers = (records or {}).get(kind, []) if cls == 1 else []
            status = 3 if records is None else 0
            header = pack('!6H', ident, 0x8400 | (flags & 256) | status,
                          1, len(answers), 0, 0)
            logging.info("DNS query: domain=%s type=%s answers=%d rcode=%d", name, RECORD_NAMES.get(kind, str(kind)),len(answers),status)
            #edited logging.info 
            sock.sendto(header + data[12:pos+4] + b''.join(encode(name)+r for r in answers),
                        self.client_address)
        except (IndexError, ValueError, struct.error):
            logging.warning("malformed DNS query")


class Missing(LookupError):
    pass


class Resolver:
    def __init__(self, address):
        self.address = address
        self.cache = {}
        self.cache_lock = threading.Lock()

    def query(self, name, kind):
        self.clear_expired_cache()

        key = domain(name), kind
        until, value = self.cache.get(key, (0, None))
        if time.monotonic() < until:
            logging.info("cache hit %s", key)
            return value
        ident = secrets.randbits(16)
        question = encode(name) + pack('!HH', kind, 1)
        packet = pack('!6H', ident, 256, 1, 0, 0, 0) + question
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.connect(self.address)
            for attempt in range(4):
                logging.info("query %s attempt=%d", key, attempt+1)
                s.send(packet)
                try:
                    data = s.recv(65535)
                except TimeoutError:
                    continue
                rid, flags, qd, count = unpack_from('!4H', data)
                if rid != ident or not flags & 32768 or qd != 1 or not data[12:].startswith(question):
                    raise OSError("invalid DNS reply")
                if flags & 15 == 3:
                    raise Missing("domain not found")
                if flags & 0x20f:
                    raise OSError("DNS failure")
                pos = 12 + len(question)
                choices = []
                for _ in range(count):
                    owner, pos = decode(data, pos)
                    typ, cls, ttl, size = unpack_from('!HHIH', data, pos)
                    pos += 10
                    if (owner, typ) == key and cls == 1:
                        if typ == MX:
                            choices.append((unpack_from('!H', data, pos)[0],
                                            decode(data, pos+2)[0], ttl))
                        else:
                            choices.append((0, socket.inet_ntoa(data[pos:pos+size]), ttl))
                    pos += size
                if not choices:
                    raise Missing("required DNS record absent")
                _, value, ttl = min(choices)
                self.cache[key] = time.monotonic() + ttl, value
                return value
        raise TimeoutError("DNS timeout after four attempts")
    #deifining clear expired cache function
    def clear_expired_cache(self):
        now = time.monotonic()

        with self.cache_lock:
            expired = [
                key for key, (expiry, _) in self.cache.items()
                if expiry <= now
            ]

            for key in expired:
                del self.cache[key]

    def resolve(self, name):
        return self.query(self.query(name, MX), A)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    with socketserver.UDPServer(('0.0.0.0', int(os.getenv('DNS_PORT', 53))), Handler) as server:
        server.records = load(os.getenv('ZONE', 'zones.txt'))
        server.serve_forever()
