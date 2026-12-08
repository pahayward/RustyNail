# RustyNail node image. The agent binary is built on the host (see tests/lab/run.sh).
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables iproute2 conntrack procps \
 && rm -rf /var/lib/apt/lists/*
COPY rustynail-agent /usr/local/bin/rustynail-agent
ENTRYPOINT ["/usr/local/bin/rustynail-agent"]
CMD ["run"]
