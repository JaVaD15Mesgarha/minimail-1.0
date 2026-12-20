import argparse
import getpass
import json
import socket
import tempfile
import uuid
from pathlib import Path

from wire import attachments, compose, download, request

def show_help():
    print("""
Available commands:
  register USER  - Create a new account
  login USER     - Login to your account
  send           - Send an email
  retry          - Retry pending email
  list           - Show inbox
  fetch ID       - Read an email
  delete ID      - Delete an email
  help           - Show this help
  quit           - Exit
    """)

def fetch(sock, mid, root):
    reply = request(sock, dict(type='FETCH', msg_id=mid))
    if reply['code'] == 200:
        items = attachments(reply['mail']['attachments'])
        if items:
            root = Path(root)
            root.mkdir(exist_ok=True, parents=True)
            dest = root / str(uuid.uuid4())
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                paths = download(sock, items, tmp)
                if paths is None:
                    return dict(type='FETCH', code=451, message='Download SHA-256 mismatch')
                for i, (p, item) in enumerate(zip(paths, items)):
                    p.rename(Path(tmp) / f"{i}_{item['name']}")
                Path(tmp).rename(dest)
            reply['saved'] = str(dest)
    return reply

def display_inbox(messages):
    if not messages:
        print("Your inbox is empty.")
        return

    for mail in messages:
        status = "READ" if mail["read"] else "UNREAD"

        print("-" * 50)
        print("Status:", status)
        print("From:", mail["from"])
        print("Subject:", mail["subject"])
        print("ID:", mail["msg_id"])

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('host')
    parser.add_argument('port', type=int, nargs='?', default=2525)
    args = parser.parse_args()
    sock = pending = account = None
    print('HELP | register <<USER>> | login <<USER>> | send | retry | list | fetch ID | delete ID | quit')
    try:
        while True:
            parts = input('mail> ').strip().split(maxsplit=1)
            if not parts:
                continue
            op = parts[0].upper()
            if op == 'HELP':
                show_help()
                continue
            try:
                paths = []
                q = dict(type=op)
                if op in ('REGISTER', 'LOGIN'):
                    if len(parts) < 2:
                            print(f"Missing argument for {op}")
                            continue
                    q.update(user=parts[1], password=getpass.getpass())
                elif op in ('FETCH', 'DELETE'):
                    if len(parts) < 2:
                        print(f"Missing argument for {op}")
                        continue
                    q.update(msg_id=parts[1])
                elif op == 'SEND':
                    dest = input('To: ')
                    subject = input('Subject: ')
                    body = input('Body: ')
                    while name := input('File path (Enter to finish): '):
                        path = Path(name.strip('"')).resolve()

                        if not path.is_file():
                            print("File does not exist:", path)
                            continue

                        paths.append(path)
                    q = compose(dest, subject, body, paths)
                    pending = account, q, paths
                    print('ID', q['msg_id'])
                elif op == 'RETRY':
                    if not pending or not account or pending[0] != account:
                        print('Log in as the original sender with a pending message.')
                        continue
                    _, q, paths = pending
                elif op not in ('LIST', 'QUIT'):
                    print('Unknown command')
                    continue
                if not sock:
                    sock = socket.create_connection((args.host, args.port), timeout=60)
                if op == 'FETCH':
                    reply = fetch(sock, parts[1], 'downloads')
                else:
                    reply = request(sock, q, paths)
                if op == 'LIST' and reply['code'] == 200:
                    display_inbox(reply['messages'])
                else:
                    print(json.dumps(reply, ensure_ascii=False, indent=2))
                if op == 'LOGIN' and reply['code'] == 200:
                    account = q['user']
                if q['type'] == 'SEND' and reply['code'] != 451:
                    pending = None
                if op == 'QUIT':
                    break
            except (IndexError, KeyError, ValueError, OSError) as exc:
                print('Error:', exc, 'Reconnect with login USER. For uncertain delivery use retry.')
                if sock:
                    sock.close()
                sock = account = None
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        if sock:
            sock.close()


if __name__ == '__main__':
    main()
