# syntax=docker/dockerfile:1

# golang:1.26-alpine, pinned by digest (Dependabot updates it).
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/alerter ./cmd/alerter

# Distroless static: no shell, no package manager, non-root. The state file goes on a volume.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/alerter /alerter
USER nonroot:nonroot
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s CMD ["/alerter", "-healthcheck", "http://127.0.0.1:8090/healthz"]
ENTRYPOINT ["/alerter"]
CMD ["-config", "/etc/alerter/config.yaml", "-rules", "/etc/alerter/rules.yaml"]
