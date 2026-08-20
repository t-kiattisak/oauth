.PHONY: help dev build gen-keys migrate seed test down clean tidy

help:
	@echo "Available commands:"
	@echo "  make gen-keys   - Generate RSA 2048-bit keys for JWT signing"
	@echo "  make dev        - Generate keys and boot up all Docker services"
	@echo "  make build      - Build all Docker images"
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
