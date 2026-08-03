# Single multi-stage build for every HookRelay binary. SERVICE selects which one
# ends up as the entrypoint, so all five services share one build cache layer for
# dependencies and one for the compiled module.
FROM golang:1.26.5-alpine3.23 AS build

WORKDIR /src

# Dependency layer: only invalidated when go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG SERVICE
RUN test -n "$SERVICE" || (echo "SERVICE build-arg is required" >&2 && exit 1)
# CGO is off so the binary runs on a scratch-like base with no libc.
# -trimpath keeps build paths out of the binary; -s -w drops the symbol table.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
        -o /out/service ./cmd/${SERVICE}

FROM alpine:3.22

# ca-certificates is needed to deliver to https:// destinations.
RUN apk add --no-cache ca-certificates=20260611-r0 curl=8.14.1-r3 \
    && adduser -D -u 10001 hookrelay

COPY --from=build /out/service /usr/local/bin/service

USER hookrelay
ENTRYPOINT ["/usr/local/bin/service"]
