"""Run from the repository root with Docker Compose v2."""
import csv
import subprocess
import time
from pathlib import Path

OUT = Path('results')


def dc(*args, check=True, capture=False):
    result = subprocess.run(['docker', 'compose', *args], check=check,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout


def inside(service, *args, **options):
    return dc('exec', '-T', service, *args, **options)


def report():
    def packets(mode, query):
        data = inside('a', 'tshark', '-r', f'results/{mode}.pcap', '-Y', query,
                      '-T', 'fields', '-e', 'frame.number', capture=True)
        return data.decode().split()

    def first(numbers):
        return ', '.join(numbers[:3]) or 'No match. Repeat the capture.'

    handshake = packets('normal', 'ip.src==10.0.0.2 && ip.dst==10.0.0.3 && tcp.flags.syn==1 && tcp.dstport==2525')
    mx = packets('normal', 'dns.flags.response==0 && dns.qry.type==15 && dns.qry.name=="b.test"')
    a = packets('normal', 'dns.flags.response==0 && dns.qry.type==1 && dns.qry.name=="mail.b.test"')
    retries = packets('loss', 'ip.src==10.0.0.2 && ip.dst==10.0.0.3 && tcp.dstport==2525 && tcp.analysis.retransmission')
    lines = ['# MiniMail traffic analysis', '',
             'Capture point is eth0 on a. Frame numbers are local to each capture.',
             f'In normal.pcap the MX query for b.test appears at {first(mx)} and the A query for mail.b.test at {first(a)}.',
             f'The TCP connection to b on port 2525 starts with SYN at {first(handshake)}.',
             f'In loss.pcap tshark flags retransmission from a to b at {first(retries)}.',
             'The loss run applies netem on egress eth0 of a and b only (10 ms delay, 1% loss).',
             'TCP can retransmit missing segments. SHA-256 and byte counts verify delivery independently.',
             '', '|Run|From → to|Bytes|Seconds|Result|SHA-256 equal|',
             '|---|---|---:|---:|---|---|']
    times = {}
    with open(OUT/'network.csv', encoding='utf8') as f:
        for r in csv.DictReader(f):
            mode = r['mode']
            match = str(r['sha256_src'] == r['sha256_dst']) if r['sha256_src'] else '—'
            lines.append(f"|{mode}|{r['sender']} → {r['recipient']}|{r['file_bytes']}|"
                         f"{r['duration_seconds']}|{r['result']}|{match}|")
            if r['result'] == 'success':
                times[mode] = float(r['duration_seconds'])
    if 'normal' in times and 'loss' in times:
        lines += ['', f"Loss run minus baseline = {times['loss']-times['normal']:+.4f} s.",
                  'Timing covers SEND through verified FETCH. Both delay and loss changed together.'
                  ' One run per condition cannot isolate their individual effects.']
    (OUT/'report.md').write_text('\n'.join(lines)+'\n', encoding='utf8')
    if not all((handshake, mx, a, retries)):
        raise RuntimeError('Missing capture evidence. Review report.md and rerun the experiment.')


def main():
    OUT.mkdir(exist_ok=True)
    dc('up', '-d', '--build', '--force-recreate', 'dns', 'a', 'b', 'reference', 'tester')
    time.sleep(4)
    for service in ('a', 'b'):
        inside(service, 'ip', 'addr', 'show', 'eth0')
        inside(service, 'ethtool', '-K', 'eth0', 'tso', 'off', 'gso', 'off', 'gro', 'off',
               check=False)
    (OUT/'network.csv').write_bytes(b'')
    changed = []
    try:
        for mode in ('normal', 'loss', 'reference'):
            if mode == 'loss':
                for name in ('a', 'b'):
                    inside(name, 'tc', 'qdisc', 'add', 'dev', 'eth0', 'root',
                           'netem', 'delay', '10ms', 'loss', '1%')
                    changed.append(name)
            if mode != 'reference':
                dc('exec', '-d', 'a', 'sh', '-c',
                   f'echo $$ >/tmp/capture.pid && exec tcpdump -Z root -U -i eth0 -s 0 '
                   f'-w results/{mode}.pcap "udp port 53 or (host 10.0.0.3 and tcp port 2525)"')
                time.sleep(2)
            try:
                inside('tester', 'python', '-u', '-c',
                       f"import bench; bench.run('{mode}', csv_path='results/network.csv')")
            finally:
                if mode != 'reference':
                    time.sleep(2)
                    inside('a', 'sh', '-c', 'kill -INT "$(cat /tmp/capture.pid)"')
                    time.sleep(1)
                if mode == 'loss':
                    for name in changed:
                        with open(OUT/'netem.log', 'ab') as log:
                            log.write(inside(name, 'tc', '-s', 'qdisc', 'show', 'dev', 'eth0', capture=True))
                        inside(name, 'tc', 'qdisc', 'del', 'dev', 'eth0', 'root')
                    changed.clear()
    finally:
        for name in changed:
            inside(name, 'tc', 'qdisc', 'del', 'dev', 'eth0', 'root', check=False)
        (OUT/'docker.log').write_bytes(dc('logs', '--no-color', capture=True))
    report()


if __name__ == '__main__':
    main()
