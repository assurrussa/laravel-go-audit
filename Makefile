.PHONY: check test consumer

check: test consumer
	go vet ./...
	golangci-lint run ./...
	test -z "$$(gofmt -l *.go examples/standalone/*.go)"

test:
	go test -race -count=1 ./...

consumer:
	python3 scripts/test-consumer.py
