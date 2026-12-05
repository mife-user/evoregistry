.PHONY: build test vet dev clean

BINARY := bin/evoregistry

build:
	go build -o $(BINARY) ./cmd/evoregistry

vet:
	go vet ./...

test:
	go test -v ./...

dev:
	go run ./cmd/evoregistry server --dev --addr 127.0.0.1:8080

clean:
	rm -rf bin data
