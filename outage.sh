#!/bin/sh
# Linux VM only. Isolate the destination in the test network during RELAY.
set -eu
cd "$(dirname "$0")"
export COMPOSE_FILE=offline.yml
T=$(docker compose ps -q tester)
mkdir -p results
A=$(docker inspect -f '{{.State.Pid}}' $(docker compose ps -q a))
B=$(docker inspect -f '{{.State.Pid}}' $(docker compose ps -q b))
na() { nsenter -t "$A" -n "$@"; }
nb() { nsenter -t "$B" -n "$@"; }
restore() {
  nb ip link set eth0 up || true
  na tc qdisc del dev eth0 root || true
}
na tc qdisc add dev eth0 root netem rate 1mbit
trap restore EXIT
docker exec "$T" python -u -c "import bench; bench.run('interrupt',csv_path='results/outage.csv')" >results/interruption.log 2>&1 &
c=$!
found=no
for i in $(seq 1 1500); do
  for f in /proc/$B/root/data/tmp*/0; do
    if [ -f "$f" ] && [ -s "$f" ]; then
      nb ip link set eth0 down
      echo "b eth0 down" | tee results/link.log
      date | tee -a results/link.log
      ls -l "$f" | tee -a results/link.log
      sleep 24
      found=yes
      break 2
    fi
  done
  sleep 0.05
done
restore
trap - EXIT
wait "$c" || true
echo "b eth0 up, interrupted=$found" | tee -a results/link.log
date >>results/link.log
ls -la /proc/$B/root/data >>results/link.log
docker exec "$T" python -c 'from bench import *;s=ExitStack();b=login(s,"10.0.0.3","bob","bob-pass");print(request(b,dict(type="LIST")))' >>results/link.log 2>&1 || true
docker logs $(docker compose ps -q a) >results/outage-a.log 2>&1
docker logs $(docker compose ps -q b) >results/outage-b.log 2>&1
cat results/outage.csv results/interruption.log results/link.log
