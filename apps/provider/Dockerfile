# Build Stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git ca-certificates

# Copy dependency definition
COPY apps/provider/go.mod apps/provider/go.sum ./
RUN go mod download

# Copy source code
COPY apps/provider/ ./

# Build binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /goauth-provider ./cmd/server

# Runtime Stage
FROM alpine:3.19

WORKDIR /app
RUN apk --no-cache add ca-certificates tzdata

COPY --from=builder /goauth-provider /app/goauth-provider
COPY apps/provider/web /app/web

EXPOSE 8080

CMD ["/app/goauth-provider"]
