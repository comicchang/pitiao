FROM golang:1.23-bookworm AS builder

WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY web ./web
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openclaw-secure-gateway .

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    gnupg \
    gnupg-agent \
    openssh-client \
    python3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/openclaw-secure-gateway /usr/local/bin/openclaw-secure-gateway
COPY scripts/remote-ssh-agent scripts/remote-gpg-sign scripts/approve-repo /usr/local/bin/
RUN chmod 755 /usr/local/bin/openclaw-secure-gateway \
    /usr/local/bin/remote-ssh-agent \
    /usr/local/bin/remote-gpg-sign \
    /usr/local/bin/approve-repo

ENTRYPOINT ["/usr/local/bin/openclaw-secure-gateway"]
