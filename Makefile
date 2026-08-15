BINARY  := constellation
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build build-linux release check fmt vet clean

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/constellation

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/$(BINARY)-linux-amd64 ./cmd/constellation

release:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/$(BINARY)-linux-amd64 ./cmd/constellation
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/$(BINARY)-linux-arm64 ./cmd/constellation

check: fmt vet
	go build ./...

fmt:
	gofmt -l -w .

vet:
	go vet ./...

clean:
	rm -rf dist $(BINARY)
