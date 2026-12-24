FROM debian:bookworm-slim
ARG OPENGREP_VERSION=v2.1.0
ARG OPENGREP_SHA256=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl netbase \
 && curl -fsSL -o /usr/local/bin/opengrep \
    "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_aarch64" \
 && echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c - \
 && chmod +x /usr/local/bin/opengrep \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["opengrep"]
