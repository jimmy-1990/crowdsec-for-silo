# The same image as the crowdsec service, because this uses its cscli on the same database.
# docker-compose.yml fills it in.
ARG CROWDSEC

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /helper .

FROM ${CROWDSEC}
COPY --from=build /helper /usr/local/bin/helper
COPY start.sh /start.sh
ENTRYPOINT ["/start.sh"]
