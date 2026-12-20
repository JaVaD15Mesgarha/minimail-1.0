"""End-to-end validation and timing on running servers."""
import csv
import json
import os
import socket
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from client import fetch
from wire import compose, request, metadata


def check(reply, *expected):
    print(json.dumps(reply, ensure_ascii=False), flush=True)
    if reply['code'] not in expected:
        raise RuntimeError(reply)
    return reply


def login(stack, ip, name, password):
    s = stack.enter_context(socket.create_connection((ip, 2525), 60))
    auth = dict(user=name, password=password)
    if name != 'carol':
        check(request(s, dict(type='REGISTER', **auth)), 200, 409)
    check(request(s, dict(type='LOGIN', **auth)), 200)
    return s


def transfer(src, dst, sender, to, files, mode, root, csv_path):
    mail = compose(to, 'سلام', 'MiniMail ✓', files)
    status = 'failure'
    digest = ''
    start = time.perf_counter()
    try:
        check(request(src, mail, files), 200)
        mid = mail['msg_id']
        reply = check(fetch(dst, mid, root), 200)
        got = reply['mail']
        if got['from'] != sender or any(got[k] != mail[k] for k in
                                        ('msg_id', 'to', 'subject', 'body', 'attachments')):
            raise RuntimeError('mail contents differ')
        if files:
            info = metadata(next(Path(reply['saved']).iterdir()))
            digest = info['sha256']
            if digest != mail['attachments'][0]['sha256'] or info['size'] != 1048576:
                raise RuntimeError('file mismatch')
        status = 'success'
    finally:
        elapsed = time.perf_counter() - start
        item = next(iter(mail['attachments']), {})
        row = [mode, sender, to, item.get('size', 0), f'{elapsed:.6f}', status,
               item.get('sha256', ''), digest, mail['msg_id']]
        print(row, flush=True)
        with open(csv_path, 'a', newline='', encoding='utf8') as f:
            writer = csv.writer(f)
            if not f.tell():
                writer.writerow(['mode', 'sender', 'recipient', 'file_bytes', 'duration_seconds',
                                 'result', 'sha256_src', 'sha256_dst', 'msg_id'])
            writer.writerow(row)


def run(mode, prefix='10.0.0.', csv_path='results/results.csv'):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        file = folder / 'sample.bin'
        file.write_bytes(bytes(range(256)) * 4096)
        a = login(stack, prefix+'2', 'alice', 'alice-pass')
        if mode.endswith('reference'):
            c = login(stack, prefix+'4', 'carol', 'carol-pass')
            for files in ([], [file]):
                transfer(a, c, 'alice@a.test', 'carol@c.test', files, mode, folder, csv_path)
                transfer(c, a, 'carol@c.test', 'alice@a.test', files, mode, folder, csv_path)
        else:
            b = login(stack, prefix+'3', 'bob', 'bob-pass')
            transfer(a, b, 'alice@a.test', 'bob@b.test', [file], mode, folder, csv_path)


if __name__ == '__main__':
    run(sys.argv[1])
