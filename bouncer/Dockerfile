# After changing this or a file that it copies, run .github/images.sh update
FROM alpine:3.25
LABEL org.opencontainers.image.source=https://github.com/jimmy-1990/crowdsec-for-silo
LABEL org.opencontainers.image.description="CrowdSec's firewall bouncer, set up for crowdsec-for-silo. Unofficial."
ARG TARGETARCH
ARG VERSION=v0.0.38
RUN apk add --no-cache nftables iproute2-ss curl
RUN set -eu; \
    arch="${TARGETARCH:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}"; \
    case "$arch" in \
      amd64) sum=3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e ;; \
      arm64) sum=5da2f17c05d042748fbc8eed9b8c3dfaeeac571c81b087a600fa2ba226c2116c ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    wget -qO /tmp/b.tgz "https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/${VERSION}/crowdsec-firewall-bouncer-linux-${arch}.tgz"; \
    echo "$sum  /tmp/b.tgz" | sha256sum -c -; \
    tar xzf /tmp/b.tgz -C /tmp; \
    install -m 0755 "/tmp/crowdsec-firewall-bouncer-${VERSION}/crowdsec-firewall-bouncer" /usr/local/bin/; \
    rm -rf /tmp/*
COPY config.yaml /etc/bouncer.yaml
COPY bans.nft /etc/bans.nft
COPY THIRD_PARTY_LICENSES.txt /THIRD_PARTY_LICENSES.txt
COPY blocked.sh /blocked.sh
COPY blocklist.sh /blocklist.sh
COPY lists.sh /lists.sh
COPY ports.sh /ports.sh
COPY start.sh /start.sh
ENTRYPOINT ["/start.sh"]
