# Build Stage
FROM golang:1.22-alpine AS builder

WORKDIR /app
RUN apk add --no-cache git ca-certificates

COPY apps/resource-server/go.mod apps/resource-server/go.sum* ./
RUN go mod download || true

COPY apps/resource-server/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /goauth-resource-server ./cmd/server

# Runtime Stage
FROM alpine:3.19
WORKDIR /app
RUN apk --no-cache add ca-certificates tzdata

COPY --from=builder /goauth-resource-server /app/goauth-resource-server

EXPOSE 8081

CMD ["/app/goauth-resource-server"]
