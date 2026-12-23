#!/bin/sh
# Builds microReticulum's four interop senders for `make mrns`. Test tooling
# only, never shipped.
#
#   mrns_build.sh <microReticulum checkout> <out dir> [dir of already fetched libraries]
#
# One CMake build per sender, in <out>/<scenario>, because a plain build of
# its repository doesn't give programs that can be tested on one machine:
#
#   - The test's addresses must reach its UDP interface. Its CMake gives them
#     to each sender's main.cpp only; the interface is a library of its own and
#     keeps its defaults, so all four would bind 0.0.0.0:4242 and send to
#     255.255.255.255 — announcing to the whole network. Here they are compiler
#     flags for everything, which is how its PlatformIO builds pass them.
#   - Its tables are kept in memory (RNS_PERSIST_*=0, said outright: left
#     unsaid, its Type.h turns them on). The senders switch transport off, and
#     the file-backed tables are only opened when transport is on, so with
#     them a sender can't remember a single announce, from anyone.
#   - No unit tests, examples or provisioning: the senders don't use them.
#
# Its CMake fetches seven libraries from GitHub (ArduinoJson, MsgPack,
# ArxContainer, ArxTypeTraits, DebugLog, Crypto, microStore), once: the later
# builds use the first one's copies.
set -eu
if [ $# -lt 2 ]; then
  echo "usage: $0 <microReticulum checkout> <out dir> [dir of fetched libraries]" >&2
  exit 2
fi
SRC=$1; OUT=$2; DEPS=${3:-}
mkdir -p "$OUT"
for t in packet:14253:14252 link:14255:14254 request:14257:14256 resource:14243:14242; do
  name=${t%%:*}; rest=${t#*:}; ours=${rest%%:*}; theirs=${rest#*:}
  flags="-DDEFAULT_UDP_LOCAL_HOST=\\\"127.0.0.1\\\" -DDEFAULT_UDP_REMOTE_HOST=\\\"127.0.0.1\\\""
  flags="$flags -DDEFAULT_UDP_LOCAL_PORT=$ours -DDEFAULT_UDP_REMOTE_PORT=$theirs"
  flags="$flags -DRNS_PERSIST_PATHS=0 -DRNS_PERSIST_KNOWN_DESTINATIONS=0 -DRNS_PERSIST_HASHLIST=0"
  set -- -S "$SRC" -B "$OUT/$name" -DRNS_BUILD_TESTS=OFF -DRNS_BUILD_EXAMPLES=OFF \
    -DRNS_PERSIST_PATHS=OFF -DRNS_PERSIST_KNOWN_DESTINATIONS=OFF -DRNS_PERSIST_HASHLIST=OFF -DRNS_USE_PROVISIONING=OFF \
    "-DCMAKE_CXX_FLAGS=$flags"
  if [ -n "$DEPS" ]; then
    set -- "$@" "-DRNS_ARDUINOJSON_SOURCE_DIR=$DEPS/arduinojson-src" "-DRNS_MSGPACK_SOURCE_DIR=$DEPS/msgpack-src" \
      "-DRNS_CRYPTO_SOURCE_DIR=$DEPS/crypto-src" "-DRNS_MICROSTORE_SOURCE_DIR=$DEPS/microstore-src" \
      "-DRNS_ARXCONTAINER_SOURCE_DIR=$DEPS/arxcontainer-src" "-DRNS_ARXTYPETRAITS_SOURCE_DIR=$DEPS/arxtypetraits-src" \
      "-DRNS_DEBUGLOG_SOURCE_DIR=$DEPS/debuglog-src"
  fi
  log="$OUT/$name.log"
  if ! { cmake "$@" && cmake --build "$OUT/$name" -j "${JOBS:-4}" --target "${name}_interop_sender"; } > "$log" 2>&1; then
    tail -n 25 "$log" >&2
    echo "building ${name}_interop_sender failed: the whole log is $log" >&2
    exit 1
  fi
  [ -n "$DEPS" ] || DEPS="$OUT/$name/_deps" # fetched once
  echo "built $OUT/$name/test_interop/${name}_interop_sender"
done
