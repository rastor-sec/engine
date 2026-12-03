.PHONY: build test vet fmt run clean

build:
	go build -trimpath -o bin/appsec-engine ./cmd/appsec-engine

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

run:
	go run ./cmd/appsec-engine scan --path .

clean:
	rm -rf bin
