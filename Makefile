.PHONY: build test race cover vet fmt run clean docker release-check

VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/appsec-engine ./cmd/appsec-engine

test:
	go test ./...

race:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

vet:
	go vet ./...

fmt:
	gofmt -w .

run:
	go run ./cmd/appsec-engine scan --path .

clean:
	rm -rf bin coverage.out

docker:
	docker build --build-arg VERSION=$(VERSION) -t appsec-engine:$(VERSION) .

# Validates the release configuration locally (requires goreleaser).
release-check:
	goreleaser check
	goreleaser release --snapshot --clean
