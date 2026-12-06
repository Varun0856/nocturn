VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fmt check run explain dashboard clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/nocturn ./cmd/nocturn

test:
	go test -race -cover ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

# Everything CI runs, so you can check before you push.
check:
	@test -z "$$(gofmt -l .)" || (gofmt -d . && exit 1)
	go vet ./...
	go test -race -cover ./...

run:
	go run ./cmd/nocturn status

# Runs `nocturn explain` with the settings from .env.
explain:
	@test -f .env || (echo "copy .env.example to .env first" && exit 1)
	set -a && . ./.env && set +a && go run ./cmd/nocturn explain

# Opens the dashboard with the settings from .env.
dashboard:
	@test -f .env || (echo "copy .env.example to .env first" && exit 1)
	set -a && . ./.env && set +a && go run ./cmd/nocturn dashboard

clean:
	rm -rf bin dist
