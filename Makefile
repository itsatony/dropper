.PHONY: build run test lint fmt vet tidy docker-build docker-run docker-stop docker-logs clean

BINARY         := bin/dropper
MODULE         := github.com/vAudience/dropper
MAIN           := ./cmd/dropper
CONFIG         := configs/relay.yaml
DOCKER_IMAGE   := vaudience/dropper
DOCKER_TAG     := latest
CONTAINER_NAME := dropper-relay-dev
VERSION        := $(shell grep '  version:' versions.yaml | sed 's/.*"\(.*\)"/\1/')
BUILD_DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_COMMIT     := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS        := -ldflags "-s -w \
	-X github.com/itsatony/go-version.GitCommit=$(GIT_COMMIT) \
	-X github.com/itsatony/go-version.GitTag=v$(VERSION) \
	-X github.com/itsatony/go-version.BuildTime=$(BUILD_DATE)"

build:
	@mkdir -p bin
	go build $(LDFLAGS) -o $(BINARY) $(MAIN)

run:
	DROPPER_RELAY_LOGGING_FORMAT=console DROPPER_RELAY_LOGGING_LEVEL=debug \
	go run $(LDFLAGS) $(MAIN) relay --config $(CONFIG)

test:
	go test -race -cover -count=1 ./internal/... ./cmd/...

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .

vet:
	go vet ./...

tidy:
	go mod tidy

docker-build:
	docker build \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg GIT_TAG=v$(VERSION) \
		--build-arg BUILD_TIME=$(BUILD_DATE) \
		-t $(DOCKER_IMAGE):$(DOCKER_TAG) .

docker-run:
	@mkdir -p secrets
	docker run -d --name $(CONTAINER_NAME) \
		-p 127.0.0.1:3010:8080 \
		-v $(PWD)/configs/relay.yaml:/etc/dropper/relay.yaml:ro \
		-v $(PWD)/secrets:/run/secrets:ro \
		-v dropper-state-dev:/var/lib/dropper \
		$(DOCKER_IMAGE):$(DOCKER_TAG)

docker-stop:
	docker stop $(CONTAINER_NAME) 2>/dev/null || true
	docker rm $(CONTAINER_NAME) 2>/dev/null || true

docker-logs:
	docker logs -f $(CONTAINER_NAME)

clean:
	rm -rf bin/ coverage.*
