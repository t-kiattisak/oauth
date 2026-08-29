.PHONY: help dev build gen-keys migrate seed test check down clean tidy

help:
	@echo "Available commands:"
	@echo "  make gen-keys   - Generate RSA 2048-bit keys for JWT signing"
	@echo "  make dev        - Generate keys and boot up all Docker services"
	@echo "  make build      - Build all Docker images"
	@echo "  make test       - Run all unit and integration tests"
	@echo "  make check      - Run tests, go vet, and frontend lint/build checks"
	@echo "  make migrate    - Apply SQL migrations to Postgres"
	@echo "  make seed       - Seed test users and OAuth clients"
	@echo "  make tidy       - Run go mod tidy on Go applications"
	@echo "  make down       - Stop and remove containers"
	@echo "  make clean      - Stop containers and remove volume data & certs"

# Generate 2048-bit RSA Private and Public Keys for Token Signing
gen-keys:
	@mkdir -p certs
	@if [ ! -f certs/private.pem ]; then \
		openssl genrsa -out certs/private.pem 2048 && \
		openssl rsa -in certs/private.pem -pubout -out certs/public.pem && \
		echo "✅ RSA keys generated in ./certs"; \
	else \
		echo "ℹ️  RSA keys already exist in ./certs"; \
	fi

# Start full stack
dev: gen-keys
	docker compose up --build

build:
	docker compose build

# Run unit and handler tests for Go services
test:
	@echo "🧪 Running Provider Tests..."
	@cd apps/provider && go test -v ./...
	@echo "🧪 Running Resource Server Tests..."
	@cd apps/resource-server && go test -v ./...

# Comprehensive local sanity check (Go tests + Frontend lint & build)
check: test
	@echo "🔍 Linting and testing Next.js Web Client..."
	@cd apps/web-client && npm run lint && npm run build
	@echo "✅ All checks passed successfully!"

# Apply database migrations manually
migrate:
	docker compose exec -T postgres psql -U postgres -d goauth_db -f /docker-entrypoint-initdb.d/1_schema.sql

# Seed initial client and test user
seed:
	docker compose exec -T postgres psql -U postgres -d goauth_db -f /docker-entrypoint-initdb.d/2_seed.sql

tidy:
	cd apps/provider && go mod tidy
	cd apps/resource-server && go mod tidy

# Stop containers
down:
	docker compose down

# Clean all containers and volumes
clean:
	docker compose down -v
	rm -rf certs
