import hashlib
import json
import re
import struct
import uuid
from pathlib import Path

LIMIT = 1 << 20
BLOCK = 65536


class BadLength(ValueError):
    pass


def exact(s, n):
    data = bytearray()
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise ConnectionError("peer closed connection")
        data.extend(part)
    return bytes(data)


def frame(obj):
    data = json.dumps(obj, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()
    if not 0 < len(data) <= LIMIT:
        raise BadLength("invalid payload length")
    return struct.pack('!I', len(data)) + data


def reject(value):
    raise ValueError("invalid JSON number")


def receive(s):
    n, = struct.unpack('!I', exact(s, 4))
    if not 0 < n <= LIMIT:
        raise BadLength("invalid payload length")
    obj = json.loads(exact(s, n).decode(), parse_constant=reject)
    if not isinstance(obj, dict):
        raise ValueError("object expected")
    json.dumps(obj, ensure_ascii=False).encode()
    return obj


def request(s, obj, paths=()):
    s.sendall(frame(obj))
    reply = receive(s)
    if reply.get('code') == 202:
        if not paths:
            raise ConnectionError("unexpected upload request")
        transmit(s, paths, obj['attachments'])
        reply = receive(s)
    if reply.get('type') == 'ERROR' and reply.get('code') == 400:
        return reply
    if reply.get('type') != obj['type'] or type(reply.get('code')) is not int:
        raise ConnectionError("invalid response")
    return reply


def transmit(s, paths, items):
    for path, item in zip(paths, items, strict=True):
        remaining = item['size']
        with open(path, 'rb') as f:
            while remaining:
                data = f.read(min(BLOCK, remaining))
                if not data:
                    raise ConnectionError("source file truncated")
                s.sendall(data)
                remaining -= len(data)


def metadata(path):
    path = Path(path)
    with path.open('rb') as f:
        return dict(name=path.name, size=path.stat().st_size,
                    sha256=hashlib.file_digest(f, 'sha256').hexdigest())


def attachments(items):
    if not isinstance(items, list):
        raise ValueError
    result = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError
        name, size, sha = (item.get(k) for k in ('name', 'size', 'sha256'))
        if (not isinstance(name, str) or name in ('', '.', '..')
                or re.search(r'[/\\:\x00]', name)
                or type(size) is not int or size < 0
                or not isinstance(sha, str) or not re.fullmatch('[0-9a-f]{64}', sha)):
            raise ValueError
        result.append(dict(name=name, size=size, sha256=sha))
    return result


def download(s, items, folder):
    previous = s.gettimeout()
    s.settimeout(10)
    paths = []
    valid = True
    try:
        for i, item in enumerate(items):
            path = Path(folder) / str(i)
            paths.append(path)
            h = hashlib.sha256()
            remaining = item['size']
            with path.open('xb') as f:
                while remaining:
                    data = exact(s, min(remaining, BLOCK))
                    f.write(data)
                    h.update(data)
                    remaining -= len(data)
            valid &= h.hexdigest() == item['sha256']
        return paths if valid else None
    finally:
        s.settimeout(previous)


def compose(to, subject, body, paths):
    return dict(type='SEND', msg_id=str(uuid.uuid4()), to=to, subject=subject,
                body=body, attachments=attachments([metadata(p) for p in paths]))
