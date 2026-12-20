FROM python:3.12-slim AS base
WORKDIR /app
COPY wire.py client.py nameserver.py zones.txt ./
FROM base AS dns
CMD ["python", "-u", "nameserver.py"]
FROM base AS client
ENTRYPOINT ["python", "-u", "client.py"]
FROM base AS mail
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 tcpdump ethtool tshark && rm -rf /var/lib/apt/lists/*
COPY server.py bench.py ./
CMD ["python", "-u", "server.py"]
