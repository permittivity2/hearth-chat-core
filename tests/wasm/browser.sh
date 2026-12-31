#!/bin/bash
# tests/wasm/scenario.mjs in headless Firefox (the spike's way): serve the page, the web build and the stub from a
# temporary directory on loopback, load it in a throwaway profile, take the result the page POSTs back.
#   tests/wasm/browser.sh target/wasm-pkg/web
set -u
HERE=$(cd "$(dirname "$0")/../.." && pwd)
PKG=$(cd "${1:-target/wasm-pkg/web}" && pwd)
W=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
mkdir -p "$W/site/tests/wasm" "$W/site/tests/relay-stub" "$W/profile"
cp "$HERE/tests/wasm/browser.html" "$HERE/tests/wasm/scenario.mjs" "$W/site/tests/wasm/"
cp -r "$PKG" "$W/site/tests/wasm/pkg"
cp "$HERE/tests/relay-stub/relay.mjs" "$W/site/tests/relay-stub/"
cat >"$W/serve.py" <<'PY'
import http.server, sys, os
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, '.mjs': 'text/javascript', '.js': 'text/javascript', '.wasm': 'application/wasm'}
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers['Content-Length']); open(sys.argv[2], 'wb').write(self.rfile.read(n)); self.send_response(200); self.end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[3])), H).serve_forever()
PY
python3 -I "$W/serve.py" "$W/site" "$W/result" "$PORT" &
SRV=$!
sleep 0.5
firefox --headless --no-remote --profile "$W/profile" "http://127.0.0.1:$PORT/tests/wasm/browser.html" >/dev/null 2>&1 &
FF=$!
for _ in $(seq 1 120); do [ -s "$W/result" ] && break; sleep 0.5; done
kill "$FF" "$SRV" 2>/dev/null
wait "$FF" "$SRV" 2>/dev/null
if [ -s "$W/result" ]; then cat "$W/result"; echo; grep -q '^# all ok' "$W/result"; rc=$?; else echo "NOT OK - no result from the browser in 60 s"; rc=1; fi
rm -rf "$W"
exit $rc
