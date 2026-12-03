BIN := tshare
PREFIX ?= /usr/local

build:
	go build -trimpath -ldflags="-s -w" -o $(BIN) .

install: build
	install -m 0755 $(BIN) $(PREFIX)/bin/$(BIN)

cross:
	GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/$(BIN)-darwin-arm64 .
	GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/$(BIN)-darwin-amd64 .
	GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/$(BIN)-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/$(BIN)-linux-arm64 .

# The whole test suite, fastest first, stopping at the first failure:
#   format + vet      seconds
#   unit tests        with the race detector
#   end to end        the real binary over real HTTP: every kind of share, the
#                     GUI, the MCP server and the terminal UI in a real terminal
#                     — against fake tailscale/launchctl/yt-dlp
#   build matrix      every optional module left out, Linux, and main.go alone
# Every step runs in a throwaway home with stand-ins for tailscale, launchctl,
# notifications and the clipboard (main_test.go), so nothing on this machine is
# touched: not your shares, your Funnel mounts or your login agent.
# About 90 seconds. `make test` is the first two steps only.
test:
	@test -z "$$(gofmt -l *.go)" || { echo "gofmt needed:"; gofmt -l *.go; exit 1; }
	go vet .
	go test -race .

check: test
	go vet -tags e2e .
	go test -tags e2e -count=1 -run 'E2E|BuildMatrix' .
	@echo "check: all good"

clean:
	rm -rf $(BIN) dist

.PHONY: build install cross test check clean
