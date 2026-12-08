# Client and server hosts for the lab.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping iperf3 curl netcat-openbsd \
      python3 python3-scapy tcpdump procps \
 && rm -rf /var/lib/apt/lists/*
COPY peer.py probe.py api.py /usr/local/bin/
RUN chmod +x /usr/local/bin/peer.py /usr/local/bin/probe.py /usr/local/bin/api.py
