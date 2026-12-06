MAIN_VERSION = $(shell expr $$(date +%-Y) - 2026)
MONTH = $(shell date +%-m)
COMMIT_NUM = $(shell git rev-list --count HEAD 2>/dev/null || echo "0")
VERSION ?= $(MAIN_VERSION).$(MONTH).$(COMMIT_NUM)
BUILD_TIME = $(shell date +"%Y-%m-%dT%H:%M:%S%z")
GIT_COMMIT = $(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
LDFLAGS = -s -w -X github.com/liudf0716/clawwrt/internal/version.Version=$(VERSION) \
                  -X github.com/liudf0716/clawwrt/internal/version.BuildTime=$(BUILD_TIME) \
                  -X github.com/liudf0716/clawwrt/internal/version.GitCommit=$(GIT_COMMIT)
CGO_ENABLED = 0

.PHONY: build build-mipsel build-arm64 build-x86 check clean

build: build-arm64

build-mipsel:
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-mipsel ./cmd/clawwrt/
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-mipsel ./cmd/clawwrt-cli/

build-arm64:
	GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-arm64 ./cmd/clawwrt/
	GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-arm64 ./cmd/clawwrt-cli/

build-x86:
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-x86 ./cmd/clawwrt/
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-x86 ./cmd/clawwrt-cli/

check:
	go vet ./...
	go test -race ./...
	shellcheck scripts/*.sh

clean:
	rm -rf bin/
