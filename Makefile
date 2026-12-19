.PHONY: build test test-race vet dev release-verify clean

BINARY := bin/evoregistry
VERSION ?= 1.0.0
LDFLAGS := -s -w -X github.com/evoregistry/evoregistry/internal/app.Version=$(VERSION)

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/evoregistry

vet:
	go vet ./...

test:
	go test -v ./...

test-race:
	go test -race -count=1 ./...

dev:
	go run ./cmd/evoregistry server --dev --addr 127.0.0.1:8080

release-verify: vet test-race
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-amd64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-arm64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-darwin-amd64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-darwin-arm64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-windows-amd64.exe ./cmd/evoregistry

clean:
	rm -rf bin data
