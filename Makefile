VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0")
LDFLAGS = -s -w -X github.com/liudf0716/clawwrt/internal/version.Version=$(VERSION)
CGO_ENABLED = 0

.PHONY: build build-mipsel build-arm64 build-x86 clean

build: build-x86

build-mipsel:
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-mipsel ./cmd/clawwrt/
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-mipsel ./cmd/clawwrt-cli/

build-arm64:
	GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-arm64 ./cmd/clawwrt/
	GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-arm64 ./cmd/clawwrt-cli/

build-x86:
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-x86 ./cmd/clawwrt/
	GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o bin/clawwrt-cli-x86 ./cmd/clawwrt-cli/

clean:
	rm -rf bin/
