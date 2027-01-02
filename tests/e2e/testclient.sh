#!/bin/bash
# hearth-chat-testclient end to end against the relay stub (tests/relay-stub/relay.mjs: the M1 relay contract, in
# memory, over plain HTTP on loopback). The same commands run against a real realm (api.<bd>) in the hearth repo's
# sandbox proofs. Checks the M1 behaviour from the outside: identities published and checked, a device that is not
# on its account's signed list refused (a ghost), a second device approved and added, message requests, names, a
# leave committed by a member, safety numbers equal on both sides, settings refusing a stranger, and the canary on
# the clients but in none of the store files.
#   tests/e2e/testclient.sh [path/to/hearth-chat-testclient]
set -u
BIN=${1:-target/release/hearth-chat-testclient}
HERE=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
CANARY="HEARTH-PLAINTEXT-CANARY-e2e-$RANDOM$RANDOM"
fail=0
ok() { echo "ok - $1"; }
bad() { echo "NOT OK - $1"; fail=1; }
cleanup() { [ -n "${RELAY:-}" ] && kill "$RELAY" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

node "$HERE/tests/relay-stub/relay.mjs" "$PORT" >"$W/relay.log" 2>&1 &
RELAY=$!
for _ in $(seq 1 50); do grep -q 'relay stub' "$W/relay.log" 2>/dev/null && break; sleep 0.1; done

# one device: its state dir, its token file (the stub's token is the address), its passcode file (never argv)
mk() { # name address passcode-line
  mkdir -p "$W/$1"; chmod 700 "$W/$1"
  printf '%s' "$2" >"$W/$1.token"; printf '%s\n' "$3" >"$W/$1.pass"; chmod 600 "$W/$1.token" "$W/$1.pass"
}
tc() { local n=$1; shift; "$BIN" --api "http://127.0.0.1:$PORT/api/v1" --token-file "$W/$n.token" --state "$W/$n" --passcode-file "$W/$n.pass" --kdf-min "$@"; }
# run a device's command into $W/o (never into a pipe that closes early), then match lines of it
t() { tc "$@" >"$W/o" 2>&1; }
has() { grep -qE -- "$1" "$W/o"; }

mk ann ann@example.com 'pin:402917'
mk bob bob@example.com 'passphrase:correct horse battery staple'
mk bob2 bob@example.com 'animals:dog,cat,gerbil,hamster,monkey,elephant,giraffe'
mk cat cat@example.com 'pin:731406'
mk dan dan@example.com 'pin:550912'

t ann init --address ann@example.com --label laptop; has '^identity ann@example.com version=1' && ok "ann's first device publishes the signed list" || bad "ann identity"
tc bob init --address bob@example.com --label phone >/dev/null
tc cat init --address cat@example.com >/dev/null
tc dan init --address dan@example.com >/dev/null

G=$(tc ann create bob@example.com --name "Lunch crew" | awk '/^group /{print $2; exit}')
[ -n "$G" ] && ok "ann starts a conversation ($G)" || bad "create"
tc bob sync >"$W/o"
grep -q "^joined $G" "$W/o" && ok "bob joins" || bad "bob join"
grep -q "^request $G from=ann@example.com" "$W/o" && ok "a first chat from a stranger is a message request" || bad "request flag"
grep -q "named the conversation) Lunch crew" "$W/o" && ok "the name reached bob" || bad "name"
t bob requests; has "^request $G" && ok "it waits in Requests" || bad "requests list"
tc bob accept "$G" >/dev/null; t bob requests; has . && bad "accept" || ok "accepted"

tc ann send "$G" "hello bob $CANARY" >/dev/null
t bob sync; has "text=hello bob $CANARY" && ok "bob reads ann" || bad "bob read"
tc bob send "$G" "hello ann" >/dev/null
t ann sync; has "text=hello ann" && ok "ann reads bob" || bad "ann read"

# bob's second device registers but is not yet on bob's signed list: to everyone else it is a ghost
tc bob2 init --address bob@example.com --label tablet --join >"$W/o"
APPROVE=$(awk '/^pending /{print $2" "$3; exit}' "$W/o" | sed 's/key=//')
[ -n "$APPROVE" ] && ok "bob's tablet waits for approval" || bad "pending"
t ann create bob@example.com; G2=$(awk '/^group /{print $2}' "$W/o")
has "^skipped .*: not on their account's signed device list" && [ -n "$G2" ] && ok "a device off the signed list is skipped, the conversation made with bob's listed device" || bad "unlisted skipped: $(cat "$W/o")"
has "devices=[^ ,]*$" && ok "only one of bob's devices was added" || bad "added: $(cat "$W/o")"

# bob's phone approves the tablet: a new signed list, and the tablet added to bob's conversations
tc bob approve $APPROVE --label tablet >"$W/o"
grep -q '^identity bob@example.com version=2' "$W/o" && ok "bob's list version 2 names the tablet" || bad "approve"
grep -q "^group $G" "$W/o" && ok "bob's phone adds the tablet to the conversation" || bad "tablet added"
tc ann sync >"$W/o"
grep -q "^commit $G" "$W/o" && ! grep -q '^untrusted' "$W/o" && ok "ann takes the commit; the new list vouches for the tablet" || bad "ann commit: $(cat "$W/o")"
tc bob2 sync >"$W/o"
grep -q "^joined $G" "$W/o" && ! grep -q "^request" "$W/o" && ok "the tablet joins (its own account's conversation: no request)" || bad "tablet join"
tc ann send "$G" "to both of bob's devices" >/dev/null
t bob sync; cp "$W/o" "$W/o1"; t bob2 sync; grep -q "text=to both" "$W/o1" && has "text=to both" && ok "both of bob's devices read" || bad "two devices"

# a third person, then she leaves
t ann add "$G" cat@example.com; has "^group $G" && ok "ann adds cat" || bad "add cat"
tc bob sync >/dev/null; tc bob2 sync >/dev/null
t cat sync; has "^joined $G" && ok "cat joins" || bad "cat join"
t cat leave "$G"; has "^proposal $G" && ok "cat proposes her leave" || bad "leave"
tc ann sync >"$W/o"
grep -q "^proposal $G" "$W/o" && grep -q "^group $G" "$W/o" && ok "ann's sync commits the leave" || bad "commit leave: $(cat "$W/o")"
t cat sync; has "^removed $G" && ok "cat learns she is out" || bad "cat removed"
t bob sync; has "^commit $G" && ok "bob follows" || bad "bob follow"

# cat is added back into the conversation she left: her old state is replaced, messages flow again
t ann add "$G" cat@example.com; has "^group $G" && ok "ann adds cat back" || bad "re-add: $(cat "$W/o")"
tc bob sync >/dev/null; tc bob2 sync >/dev/null
t cat sync; has "^joined $G" && ! has "^error" && ok "cat is welcomed back into the same conversation" || bad "rejoin: $(cat "$W/o")"
tc ann send "$G" "welcome back cat" >/dev/null
t cat sync; has "text=welcome back cat" && ok "cat reads again" || bad "cat reads after rejoin"
tc cat send "$G" "thanks" >/dev/null
t ann sync; has "text=thanks" && ok "ann reads cat again" || bad "ann reads cat"

# safety numbers
A=$(tc ann verify bob@example.com | awk '/^safety bob/{ $1=$2=""; print }')
B=$(tc bob verify ann@example.com | awk '/^safety ann/{ $1=$2=""; print }')
[ -n "$A" ] && [ "$A" = "$B" ] && ok "the safety number is the same on both sides" || bad "safety numbers: '$A' vs '$B'"

# settings: dan may not start a chat with cat once cat says "only people I know"
t cat settings --who known; has 'who_may_start="known"' && ok "cat: only people she knows" || bad "settings"
t dan lookup cat@example.com; has 'accepts=false' && ok "lookup says cat does not accept dan" || bad "lookup"
t dan create cat@example.com 2>&1; has "^refused cat@example.com" && ok "the claim refuses dan" || bad "refused claim"

# bob sets chat up again with a new identity (a reinstall): his old devices stay registered until his new device
# removes them; meanwhile others skip them, and a chat with him works
mk bobnew bob@example.com 'pin:918273'
t bobnew init --address bob@example.com --label reinstall
has "^removed-device " && ok "the new setup removes bob's old devices from the relay" || bad "stale removal: $(cat "$W/o")"
t dan create bob@example.com; G3=$(awk '/^group /{print $2}' "$W/o")
[ -n "$G3" ] && ! has "^refused" && ok "a chat with bob after his new setup works" || bad "after re-setup: $(cat "$W/o")"
tc dan send "$G3" "hello again bob" >/dev/null
t bobnew sync; has "text=hello again bob" && ok "bob's new device reads it" || bad "bobnew read: $(cat "$W/o")"

# the canary: on the clients (in their encrypted transcripts), in none of the files on disk
t bob transcript; has "$CANARY" && ok "the canary reached bob (his encrypted transcript)" || bad "transcript"
if grep -rqa "$CANARY" "$W"/ann "$W"/bob "$W"/bob2 "$W"/cat; then bad "the canary is in a store file"; else ok "the canary is in none of the store files"; fi
if grep -rqa "Lunch crew" "$W"/ann "$W"/bob "$W"/bob2 "$W"/cat; then bad "a name in clear"; else ok "no name in clear either"; fi
[ "$(stat -c %a "$W/bob/store")" = 600 ] && [ "$(stat -c %a "$W/bob/device.key")" = 600 ] && ok "store and device key are 0600" || bad "modes"
# another device key opens nothing
mv "$W/bob/device.key" "$W/bob/device.key.away"; head -c 32 /dev/urandom >"$W/bob/device.key"; chmod 600 "$W/bob/device.key"
"$BIN" --api "http://127.0.0.1:$PORT/api/v1" --token-file "$W/bob.token" --state "$W/bob" show >"$W/o" 2>&1 && bad "a wrong device key opened the store" || ok "a wrong device key opens nothing ($(cat "$W/o"))"
exit $fail
