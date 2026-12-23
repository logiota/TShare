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
#                     — against fake tailscale/launchctl/yt-dlp; and two tshare
#                     installs talking Reticulum over loopback UDP
#   build matrix      every optional module left out, Linux, and main.go alone
# Every step runs in a throwaway home with stand-ins for tailscale, launchctl,
# notifications and the clipboard (main_test.go), so nothing on this machine is
# touched: not your shares, your Funnel mounts, your login agent, your rnsd or
# the LAN (no test broadcasts).
# About 90 seconds. `make test` is the first two steps only.
test:
	@test -z "$$(gofmt -l *.go)" || { echo "gofmt needed:"; gofmt -l *.go; exit 1; }
	go vet .
	go test -race .

check: test
	go vet -tags 'e2e interop mrns' .
	go test -tags e2e -count=1 -run 'E2E|BuildMatrix' .
	@echo "check: all good"

# Reticulum against the reference implementation (Python RNS and LXMF), both
# ways, on a loopback UDP pair in a throwaway config directory: packets and
# proofs, a Link's whole life, requests, Resources, and LXMF every way it
# travels, with stamps and ratchets enforced. Needs `pip install rns lxmf`;
# TSHARE_PYTHON picks the interpreter. About 40 seconds.
PYTHON ?= $(or $(TSHARE_PYTHON),python3)

interop:
	go vet -tags interop .
	TSHARE_PYTHON=$(PYTHON) TSHARE_INTEROP_REQUIRED=1 go test -tags interop -count=1 -run Interop -v .

# Reticulum against microReticulum's own interop programs: its four native
# senders (a packet each way, a Link's whole life, a request, a Resource),
# with tshare where their Python peer usually is. Loopback UDP only, on the
# ports its tests name (14242-14257). About 15 seconds.
#   make mrns-build MRNS_SRC=/path/to/microReticulum   # a clone of github.com/attermann/microReticulum
#   make mrns MRNS_SRC=/path/to/microReticulum
# mrns-build needs CMake and a C++ compiler, and its CMake fetches seven
# libraries. Don't build the senders with a plain `cmake --build`: they would
# announce to the whole network (testdata/rns/mrns_build.sh says why).
MRNS ?= $(if $(MRNS_SRC),$(MRNS_SRC)/build-tshare)

mrns-build:
	@test -n "$(MRNS_SRC)" || { echo "usage: make mrns-build MRNS_SRC=/path/to/microReticulum [MRNS=/where/to/build]"; exit 1; }
	sh testdata/rns/mrns_build.sh "$(MRNS_SRC)" "$(MRNS)"

mrns:
	@test -n "$(MRNS)" || { echo "usage: make mrns MRNS_SRC=/path/to/microReticulum (after make mrns-build), or MRNS=/where/they/were/built"; exit 1; }
	go vet -tags mrns .
	TSHARE_MRNS=$(MRNS) TSHARE_MRNS_REQUIRED=1 go test -tags mrns -count=1 -run MicroReticulum -v .

# Remake testdata/rns/vectors.json from the reference: same input, same bytes.
vectors:
	$(PYTHON) -I testdata/rns/gen_vectors.py > testdata/rns/vectors.json.new
	mv testdata/rns/vectors.json.new testdata/rns/vectors.json

clean:
	rm -rf $(BIN) dist

# What a visitor waits on, measured: a folder's listing and a small file.
bench:
	go test -run '^$$' -bench . -benchmem .

.PHONY: build install cross test check bench interop mrns mrns-build vectors clean
