VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet fmt check run clean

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

clean:
	rm -rf bin dist
