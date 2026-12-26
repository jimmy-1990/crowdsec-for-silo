# After changing this or a file that it copies, run .github/images.sh update
#
# The same version as the crowdsec service, because this uses its cscli on the same database.
# Only the two programs, because the whole image is far bigger and has a database in it that
# may not be passed on.
ARG CROWDSEC=crowdsecurity/crowdsec:v1.8.3
FROM ${CROWDSEC} AS crowdsec

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /helper .

FROM alpine:3.25
LABEL org.opencontainers.image.source=https://github.com/jimmy-1990/crowdsec-for-silo
LABEL org.opencontainers.image.description="Answers crowdsec-for-silo's Silo plugin, next to CrowdSec. Unofficial."
COPY --from=crowdsec /usr/local/bin/cscli /usr/local/bin/yq /usr/local/bin/
COPY --from=build /helper /usr/local/bin/helper
# CrowdSec's data folder links to this one, and cscli stops if it isn't there.
RUN mkdir -p /staging/var/lib/crowdsec/data/trace
COPY THIRD_PARTY_LICENSES.txt /THIRD_PARTY_LICENSES.txt
COPY start.sh /start.sh
ENTRYPOINT ["/start.sh"]
