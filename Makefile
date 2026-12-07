VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: build test vet fmt check lint fuzz cover install run explain dashboard clean demo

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

lint:
	golangci-lint run

# Explore the fuzz targets for 30 seconds each. If one finds a failing input
# it saves it under testdata/fuzz: commit that file so it stays a regression test.
fuzz:
	go test ./internal/safety -run '^$$' -fuzz FuzzClassify -fuzztime 30s
	go test ./internal/redact -run '^$$' -fuzz FuzzSecrets -fuzztime 30s
	go test ./internal/redact -run '^$$' -fuzz FuzzControls -fuzztime 30s

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

install:
	go install -trimpath -ldflags "$(LDFLAGS)" ./cmd/nocturn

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

demo:
	go run ./cmd/nocturn demo
