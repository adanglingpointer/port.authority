# port.authority container image.
#
# The daemon manages the HOST firewall, so it must run with host networking and NET_ADMIN:
#   docker compose -f packaging/docker/docker-compose.yml up -d
# Build from the repository root:
#   docker build -f packaging/docker/Dockerfile -t port-authority .
FROM golang:1.22-bookworm AS agent
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /agent
COPY agent/ ./
RUN go generate ./... && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /pa-ebpf .

FROM python:3.12-slim-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libnetfilter-queue-dev libnfnetlink-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[nfqueue]"

FROM python:3.12-slim-bookworm
LABEL org.opencontainers.image.title="port.authority" \
      org.opencontainers.image.description="AI-assisted, all-ports intrusion filter for Linux" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/adanglingpointer/port.authority"
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables libnetfilter-queue1 libnfnetlink0 procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels port-authority netfilterqueue \
 && rm -rf /wheels \
 && groupadd --system port-authority && groupadd --system port-authority-admin
COPY --from=agent /pa-ebpf /usr/lib/port-authority/pa-ebpf
COPY config/port-authority.toml /etc/port-authority/config.toml
COPY config/rules.d/example.toml.disabled /etc/port-authority/rules.d/example.toml.disabled
VOLUME ["/etc/port-authority", "/var/lib/port-authority"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD port-authority --json status >/dev/null || exit 1
ENTRYPOINT ["port-authority"]
CMD ["daemon", "--config", "/etc/port-authority/config.toml", "--secrets", "/etc/port-authority/secrets.toml"]
