# syntax=docker/dockerfile:1
# Сборка статического бинарника, затем минимальный distroless-образ без shell,
# запускаемый от непривилегированного пользователя.

FROM golang:1.24-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/notification ./cmd/notification

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/notification /notification
USER nonroot:nonroot
# /healthz слушает только 127.0.0.1:8000 для HEALTHCHECK; /metrics - :9000
# для Prometheus во внутренней сети (METRICS_ADDR)
EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 CMD ["/notification", "healthcheck"]
ENTRYPOINT ["/notification"]
