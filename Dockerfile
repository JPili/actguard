# syntax=docker/dockerfile:1

ARG VERILEDGER_IMAGE=ghcr.io/jpili/veriledger:latest

FROM golang:1.27-alpine AS builder

WORKDIR /src
ENV GOTOOLCHAIN=auto

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY gen ./gen
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/actguard ./cmd/actguard

FROM ${VERILEDGER_IMAGE} AS veriledger-bin

FROM gcr.io/distroless/static-debian12:nonroot AS suite-core

USER 65532:65532
ENV GOMEMLIMIT=140MiB
ENV GOGC=50
ENV PORT=8080
ENV ACTGUARD_IDLE_REAPER=false
ENV VERILEDGER_IDLE_POLLING=false
ENV ACTGUARD_VERILEDGER_BIN=/veriledger
ENV ACTGUARD_VERILEDGER_ADDR=127.0.0.1:50051
ENV ACTGUARD_VERILEDGER_HTTP_URL=http://127.0.0.1:8081
ENV HTTP_ADDR=127.0.0.1:8081
ENV GRPC_ADDR=127.0.0.1:50051

COPY --from=builder /out/actguard /actguard
COPY --from=veriledger-bin /veriledger /veriledger

EXPOSE 8080

ENTRYPOINT ["/actguard", "serve"]

FROM gcr.io/distroless/static-debian12:nonroot AS actguard

USER 65532:65532
ENV GOMEMLIMIT=140MiB
ENV GOGC=50
ENV PORT=8080
ENV ACTGUARD_IDLE_REAPER=false

COPY --from=builder /out/actguard /actguard

EXPOSE 8080

ENTRYPOINT ["/actguard", "serve"]
