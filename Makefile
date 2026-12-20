.PHONY: build test test-race fuzz vet dev release-verify clean

ifeq ($(OS),Windows_NT)
EXE := .exe
RACE_FLAGS := -race -p 2 -count=1
CLEAN_CMD := powershell -NoProfile -Command "foreach ($$p in 'bin','data') { if (Test-Path $$p) { Remove-Item -Recurse -Force $$p } }"
else
EXE :=
RACE_FLAGS := -race -count=1
CLEAN_CMD := rm -rf bin data
endif

BINARY := bin/evoregistry$(EXE)
VERSION ?= 1.0.0
FUZZTIME ?= 10s
LDFLAGS := -s -w -X github.com/evoregistry/evoregistry/internal/app.Version=$(VERSION)

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/evoregistry

vet:
	go vet ./...

test:
	go test -v ./...

test-race:
	go test $(RACE_FLAGS) ./...

fuzz:
	go test -fuzz=FuzzPGWireDecode -fuzztime=$(FUZZTIME) ./internal/store/pgwire
	go test -fuzz=FuzzParseYAML -fuzztime=$(FUZZTIME) ./internal/config
	go test -fuzz=FuzzSchemaValidate -fuzztime=$(FUZZTIME) ./internal/schema
	go test -fuzz=FuzzCanonicalJSON -fuzztime=$(FUZZTIME) ./internal/hash
	go test -fuzz=FuzzEgressParse -fuzztime=$(FUZZTIME) ./internal/egress
	go test -fuzz=FuzzRESPAndNATSLine -fuzztime=$(FUZZTIME) ./internal/events
	go test -fuzz=FuzzRESPDecode -fuzztime=$(FUZZTIME) ./internal/darwin

dev:
	go run ./cmd/evoregistry server --dev --addr 127.0.0.1:8080

# 注意：在 Windows 下请使用 Git Bash / MSYS2 make 执行 release-verify（POSIX 行内环境变量语法）
release-verify: vet test-race
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/evoregistry-linux-amd64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/evoregistry-linux-arm64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/evoregistry-darwin-amd64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/evoregistry-darwin-arm64 ./cmd/evoregistry
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/evoregistry-windows-amd64.exe ./cmd/evoregistry

clean:
	$(CLEAN_CMD)
