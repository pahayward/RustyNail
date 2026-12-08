# RustyNail console image. The binary is built on the host (see tests/lab/m2.sh).
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/rustynail-console --create-home rustynail
COPY rustynail-console /usr/local/bin/rustynail-console
USER 10001:10001
# 8443: HTTPS API (and UI from M3). 8444: node service (gRPC, mutual TLS).
EXPOSE 8443 8444
ENTRYPOINT ["/usr/local/bin/rustynail-console"]
CMD ["serve"]
