.PHONY: all build test cover bench fuzz lint fmt clean

all: lint test

build:
	go build -o bin/merkle ./cmd/merkle

test:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

bench:
	go test -run='^$$' -bench=. -benchmem .

FUZZTIME ?= 30s
fuzz:
	go test -run='^$$' -fuzz='^FuzzTree$$' -fuzztime=$(FUZZTIME) .
	go test -run='^$$' -fuzz='^FuzzRootFromProof$$' -fuzztime=$(FUZZTIME) .

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin coverage.out
