BINARY ?= kaneo
IMAGE ?= neurorune/kaneo:latest

.PHONY: build test vet run docker push clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/kaneo

test:
	go test ./...

vet:
	go vet ./...

run:
	go run ./cmd/kaneo

docker:
	docker build -t $(IMAGE) .

push: docker
	docker push $(IMAGE)

clean:
	rm -f $(BINARY)
