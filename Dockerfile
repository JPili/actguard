# syntax=docker/dockerfile:1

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

FROM gcr.io/distroless/static-debian12:nonroot

USER 65532:65532
ENV GOMEMLIMIT=140MiB
ENV GOGC=50
ENV PORT=8080

COPY --from=builder /out/actguard /actguard

EXPOSE 8080

ENTRYPOINT ["/actguard", "serve"]
