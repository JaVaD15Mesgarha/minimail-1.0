#!/bin/sh
set -ex
cd "$(dirname "$0")"
mkdir -p results
export COMPOSE_FILE=offline.yml
: > results/netem.log
A=$(docker inspect -f '{{.State.Pid}}' $(docker compose ps -q a))
B=$(docker inspect -f '{{.State.Pid}}' $(docker compose ps -q b))
for PID in "$A" "$B"; do
  nsenter -t "$PID" -n ip addr show eth0
  nsenter -t "$PID" -n ethtool -K eth0 tso off gso off gro off || true
done
cleanup() {
  for PID in "$A" "$B"; do
    nsenter -t "$PID" -n tc qdisc del dev eth0 root || true
  done
}
trap cleanup EXIT
: > results/network.csv
for mode in normal loss reference; do
  if [ "$mode" = loss ]; then
    for PID in "$A" "$B"; do
      nsenter -t "$PID" -n tc qdisc add dev eth0 root netem delay 10ms loss 1%
    done
  fi
  if [ "$mode" != reference ]; then
    nsenter -t "$A" -n tcpdump -Z root -U -i eth0 -s 0 -w results/$mode.pcap 'udp port 53 or (host 10.0.0.3 and tcp port 2525)' >results/$mode.capture 2>&1 &
    cap=$!
    sleep 2
  fi
  docker compose exec -T tester python -u -c "import bench; bench.run('$mode', csv_path='results/network.csv')" >results/$mode.log 2>&1 || cat results/$mode.log
  if [ "$mode" != reference ]; then
    sleep 2
    kill -INT "$cap"
    wait "$cap" || true
  fi
  if [ "$mode" = loss ]; then
    for PID in "$A" "$B"; do
      nsenter -t "$PID" -n tc -s qdisc show dev eth0 >> results/netem.log
    done
    cleanup
    trap - EXIT
  fi
done
docker compose logs --no-color >results/docker.log 2>&1
cat results/network.csv
for mode in normal loss; do
  tshark -r results/$mode.pcap -Y 'dns or tcp.flags.syn==1 or tcp.analysis.retransmission or tcp.flags.fin==1' -T fields -e frame.number -e ip.src -e ip.dst -e _ws.col.Info >results/$mode.frames
  head -20 results/$mode.frames
done
