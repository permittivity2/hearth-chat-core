#!/bin/bash
# hearth-chat (the shipped terminal client) end to end against the relay stub (tests/relay-stub/relay.mjs, in memory,
# plain HTTP on loopback). The hearth repo's sandbox script runs the same against a real realm through hearth-cli.
#   tests/e2e/hearth-chat.sh [path/to/hearth-chat] [path/to/hearth-chat built with --features test-hooks]
# Checks: setup with each passcode kind, a message request accepted, text both ways from standard input, read and the
# unread counts, a second device approved, a group of three, a leave, the safety numbers equal, the app lock (a wrong
# passcode, the daily window resumed without the passcode, `lock`, the restart rule with another boot id), serve's JSON
# lines, the files' modes, and the canary on the clients but in none of their files. With a test-hooks build also: a
# send and an add killed between the save and the post, recovered by the next run (0.1.2).
set -u
BIN=${1:-target/release/hearth-chat}
HOOKS=${2:-}
HERE=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
CANARY="HEARTH-PLAINTEXT-CANARY-cli-$RANDOM$RANDOM"
fail=0
ok() { echo "ok - $1"; }
bad() { echo "NOT OK - $1"; fail=1; }
cleanup() { [ -n "${RELAY:-}" ] && kill "$RELAY" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

node "$HERE/tests/relay-stub/relay.mjs" "$PORT" >"$W/relay.log" 2>&1 &
RELAY=$!
for _ in $(seq 1 50); do grep -q 'relay stub' "$W/relay.log" 2>/dev/null && break; sleep 0.1; done

mk() { # name address passcode-line
  printf '%s' "$2" >"$W/$1.token"; printf '%s\n' "$3" >"$W/$1.pass"; chmod 600 "$W/$1.token" "$W/$1.pass"; echo "$2" >"$W/$1.addr"
}
# hc NAME ARGS...: the device's data dir, the token on fd 3, the passcode from its 0600 file, JSON lines
hc() { local n=$1; shift; "$BIN" --json --api "http://127.0.0.1:$PORT/api/v1" --realm example.com --account "$(cat "$W/$n.addr")" --data-dir "$W/$n" --token-fd 3 --passcode-file "$W/$n.pass" --kdf-min "$@" 3<"$W/$n.token"; }
t() { hc "$@" >"$W/o" 2>&1; }
has() { grep -qE -- "$1" "$W/o"; }
# jhas JQ-FILTER: some JSON line of the last output matches (key order does not matter)
jhas() { grep '^{' "$W/o" | jq -e -s "map(select($1)) | length > 0" >/dev/null 2>&1; }

mk ann ann@example.com 'words:abacus zoning hurry mango'
mk bob bob@example.com 'passphrase:correct horse battery staple'
mk bob2 bob@example.com 'animals:dog,cat,gerbil,hamster,monkey,elephant,giraffe,penguin,badger,lion'
mk cat cat@example.com 'words:abdomen zoom hurry mango'

t ann setup --label laptop --window every-open; has '"type":"device"' && ok "ann's terminal is set up (four words)" || bad "ann setup: $(cat "$W/o")"
hc bob setup --label phone >/dev/null; hc cat setup >/dev/null
t cat status; jhas '.window=="every-open"' && ok "the unlock window defaults to every open" || bad "default window: $(cat "$W/o")"
"$BIN" --version | grep -q '^hearth-chat ' && ok "--version" || bad "--version"

G=$(hc ann new bob@example.com --name "Lunch crew" | sed -n 's/.*"type":"conversation","conversation":"\([^"]*\)".*/\1/p' | head -1)
[ -z "$G" ] && G=$(hc ann ls --offline | sed -n 's/.*"conversation":"\([^"]*\)".*/\1/p' | head -1)
[ -n "$G" ] && ok "ann starts a conversation ($G)" || bad "new"
t bob requests; jhas ".type==\"request\" and .conversation==\"$G\"" && ok "it is a message request for bob" || bad "bob's requests: $(cat "$W/o")"
t bob accept "$G"; has '"type":"accept"' && ok "bob accepts" || bad "accept: $(cat "$W/o")"

echo "hello bob $CANARY" | hc ann send "$G" >"$W/o"; has '"type":"sent"' && ok "ann sends from standard input" || bad "send: $(cat "$W/o")"
t bob ls; jhas ".conversation==\"$G\" and .name==\"Lunch crew\" and .unread==1" && ok "bob's list: the name, one unread" || bad "ls: $(cat "$W/o")"
t bob read "$G"; has "hello bob $CANARY" && ok "bob reads ann" || bad "read: $(cat "$W/o")"
t bob ls --offline; has '"unread":0' && ok "read marks it read" || bad "unread after read"
echo "hello ann" | hc bob send ann@example.com >/dev/null
t ann read "$G" --since 2; has '"text":"hello ann"' && ok "a send to an address goes to the one-to-one conversation" || bad "send by address: $(cat "$W/o")"

# a second device of bob's: --join, then approved on the first
t bob2 setup --label tablet --join; APPROVE=$(grep '^{' "$W/o" | jq -r 'select(.type=="pending") | "\(.device) \(.key)"')
[ -n "$APPROVE" ] && ok "bob's tablet waits for approval" || bad "join: $(cat "$W/o")"
# shellcheck disable=SC2086
t bob approve $APPROVE --label tablet; has '"type":"approved"' && ok "bob's phone approves it" || bad "approve: $(cat "$W/o")"
hc ann sync >/dev/null
echo "to both of bob's devices" | hc ann send "$G" >/dev/null
t bob2 read "$G"; has "to both of bob" && ok "the tablet reads on" || bad "tablet read: $(cat "$W/o")"
t bob devices; has '"approved":true.*' && ok "devices lists them" || bad "devices"

# a third person, then she leaves
t ann add "$G" cat@example.com; has '"type":"committed"' && ok "ann adds cat" || bad "add: $(cat "$W/o")"
t cat accept "$G"; t cat members "$G"; [ "$(grep -c '"type":"member"' "$W/o")" = 3 ] && ok "cat sees three people" || bad "members: $(cat "$W/o")"
t cat leave "$G"; has '"type":"left"' && ok "cat leaves" || bad "leave: $(cat "$W/o")"
hc ann sync >/dev/null; hc bob sync >/dev/null
t cat sync; has '"removed_me":true' && ok "cat learns she is out" || bad "cat out: $(cat "$W/o")"

A=$(hc ann verify bob@example.com | sed -n 's/.*"number":"\([0-9]*\)".*/\1/p')
B=$(hc bob verify ann@example.com --mark | sed -n 's/.*"number":"\([0-9]*\)".*/\1/p')
[ -n "$A" ] && [ "$A" = "$B" ] && ok "the safety number is the same on both sides" || bad "safety: '$A' vs '$B'"

# the app lock
printf 'words:abacus abdomen zoom hurry\n' >"$W/wrong.pass"; chmod 600 "$W/wrong.pass"
"$BIN" --json --realm example.com --account ann@example.com --data-dir "$W/ann" --passcode-file "$W/wrong.pass" unlock >"$W/o" 2>&1; c=$?
[ $c = 3 ] && has 'wrong passcode' && ok "a wrong passcode: exit 3, the store's words" || bad "wrong passcode: $c $(cat "$W/o")"
chmod 644 "$W/wrong.pass"; "$BIN" --realm example.com --account ann@example.com --data-dir "$W/ann" --passcode-file "$W/wrong.pass" status >"$W/o" 2>&1
grep -q '' "$W/o"; "$BIN" --realm example.com --account ann@example.com --data-dir "$W/ann" --passcode-file "$W/wrong.pass" unlock >"$W/o" 2>&1
has 'chmod 600' && ok "a passcode file others can read is refused" || bad "mode check: $(cat "$W/o")"
t ann lock-settings --window daily --wipe-after 8; jhas '.window=="daily" and .wipe_after==8' && ok "lock-settings: daily, wipe after 8" || bad "lock-settings: $(cat "$W/o")"
t ann unlock; has '"type":"unlocked"' || bad "unlock"
# within the window and this boot: no passcode needed (none given, no terminal)
"$BIN" --json --realm example.com --account ann@example.com --data-dir "$W/ann" --api "http://127.0.0.1:$PORT/api/v1" --token-fd 3 ls --offline 3<"$W/ann.token" </dev/null >"$W/o" 2>&1
has "\"conversation\":\"$G\"" && ok "within the window the store opens without the passcode" || bad "resume: $(cat "$W/o")"
if [ -n "$HOOKS" ]; then
  echo "another-boot-$RANDOM" >"$W/boot"
  HEARTH_CHAT_TEST_BOOT_ID_FILE="$W/boot" setsid "$HOOKS" --json --realm example.com --account ann@example.com --data-dir "$W/ann" status >"$W/o" 2>&1 </dev/null
  has '"resumable":false' && ok "after a restart (another boot id) the cached unlock is not resumable" || bad "restart status: $(cat "$W/o")"
  HEARTH_CHAT_TEST_BOOT_ID_FILE="$W/boot" setsid "$HOOKS" --json --realm example.com --account ann@example.com --data-dir "$W/ann" ls --offline >"$W/o" 2>&1 </dev/null; c=$?
  [ $c = 3 ] && ok "after a restart the passcode is required (exit 3)" || bad "restart rule: $c $(cat "$W/o")"
  "$BIN" --json --realm example.com --account ann@example.com --data-dir "$W/ann" status >"$W/o" 2>&1
  has '"resumable":false' && ok "and the old boot's cached unlock is deleted, not kept for later" || bad "cached unlock kept: $(cat "$W/o")"
  hc ann unlock >/dev/null
fi
t ann lock; has '"type":"locked"' || bad "lock"
setsid "$BIN" --json --realm example.com --account ann@example.com --data-dir "$W/ann" ls --offline </dev/null >"$W/o" 2>&1; c=$?
[ $c = 3 ] && ok "after lock the passcode is needed again" || bad "lock: $c $(cat "$W/o")"

# serve: JSON lines in and out
{ printf '{"op":"token","token":"bob@example.com"}\n{"id":1,"op":"cmd","args":["ls","--offline"]}\n'
  printf '{"id":2,"op":"cmd","args":["send","%s"],"text":"from serve %s"}\n{"id":3,"op":"lock"}\n{"id":4,"op":"cmd","args":["ls","--offline"]}\n{"op":"quit"}\n' "$G" "$CANARY"
} | setsid "$BIN" --api "http://127.0.0.1:$PORT/api/v1" --realm example.com --account bob@example.com --data-dir "$W/bob" --passcode-file "$W/bob.pass" --kdf-min serve >"$W/o" 2>&1
has '"type":"ready"' && jhas '.id==1 and .type=="done"' && jhas '.id==2 and .type=="sent"' && ok "serve: ls and send by JSON lines" || bad "serve: $(cat "$W/o")"
jhas '.id==4 and .type=="error" and .reason=="locked"' && ok "serve: a command after lock is refused as locked" || bad "serve lock: $(cat "$W/o")"
t ann unlock; t ann read "$G" --since 3; has "from serve $CANARY" && ok "ann reads what serve sent" || bad "serve's message: $(cat "$W/o")"

# a crash between the save and the post (0.1.2, fable-1 F6): the moved state and the exact post are saved first, the
# next run posts the SAME bytes (a message with the same client_id) before anything else, and nothing is lost
if [ -n "$HOOKS" ]; then
  hch() { local n=$1; shift; "$HOOKS" --json --api "http://127.0.0.1:$PORT/api/v1" --realm example.com --account "$(cat "$W/$n.addr")" --data-dir "$W/$n" --token-fd 3 --passcode-file "$W/$n.pass" --kdf-min "$@" 3<"$W/$n.token"; }
  echo "killed before the post $CANARY" | HEARTH_CHAT_TEST_KILL_BEFORE_POST=message hch ann send "$G" >"$W/o" 2>&1; c=$?
  [ $c = 137 ] && ok "a send killed between the save and the post (SIGKILL)" || bad "kill hook: $c $(cat "$W/o")"
  t bob read "$G"; has "killed before the post" && bad "the relay had it before the re-post" || ok "nothing reached the relay"
  t ann sync; jhas '.type=="sent" and .recovered==true' && ok "the next run posts the saved message again" || bad "recovery: $(cat "$W/o")"
  t ann sync; jhas '.recovered==true' && bad "posted twice" || ok "once only"
  echo "after the recovery" | hc ann send "$G" >/dev/null
  t bob read "$G"; [ "$(grep -c 'killed before the post' "$W/o")" = 1 ] && has "after the recovery" && ok "bob reads both, the recovered one once: no ratchet step reused" || bad "bob after recovery: $(cat "$W/o")"
  HEARTH_CHAT_TEST_KILL_BEFORE_POST=commit hch ann add "$G" cat@example.com >"$W/o" 2>&1; c=$?
  [ $c = 137 ] && ok "an add killed between the save and the post" || bad "commit kill: $c $(cat "$W/o")"
  t ann sync; jhas '.type=="committed" and .recovered==true' && ok "the next run posts the saved commit" || bad "commit recovery: $(cat "$W/o")"
  t cat sync; jhas ".conversation==\"$G\"" && ok "cat is added back" || bad "cat back: $(cat "$W/o")"
  echo "cat is back" | hc ann send "$G" >/dev/null
  hc cat accept "$G" >/dev/null 2>&1; t cat read "$G"; has "cat is back" && ok "and reads on: the epoch moved on both sides" || bad "cat read after recovery: $(cat "$W/o")"
  t ann remove "$G" cat@example.com; has '"type":"committed"' || bad "remove cat again: $(cat "$W/o")"
fi

# the alpha notice: one line on standard error for send/new in a person's mode, none with --json or the env var
NOTICE="Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice."
echo "x" | "$BIN" --api "http://127.0.0.1:$PORT/api/v1" --realm example.com --account ann@example.com --data-dir "$W/ann" --token-fd 3 --passcode-file "$W/ann.pass" send "$G" 3<"$W/ann.token" 2>"$W/e" >/dev/null
[ "$(grep -cxF "$NOTICE" "$W/e")" = 1 ] && ok "send prints the alpha notice once" || bad "notice: $(cat "$W/e")"
echo "x" | hc ann send "$G" 2>"$W/e" >/dev/null; grep -qF "alpha software" "$W/e" && bad "a notice in --json mode" || ok "no notice with --json"
echo "x" | HEARTH_CHAT_NO_ALPHA_NOTICE=1 "$BIN" --api "http://127.0.0.1:$PORT/api/v1" --realm example.com --account ann@example.com --data-dir "$W/ann" --token-fd 3 --passcode-file "$W/ann.pass" send "$G" 3<"$W/ann.token" 2>"$W/e" >/dev/null
grep -qF "alpha software" "$W/e" && bad "the env var did not silence it" || ok "HEARTH_CHAT_NO_ALPHA_NOTICE=1 silences it"
mk dan dan@example.com 'words:acid zoom hurry mango'
HEARTH_CHAT_NO_ALPHA_NOTICE=1 hc dan setup 2>"$W/e" >/dev/null
grep -qF "the server cannot recover them" "$W/e" && grep -qF "No external security review" "$W/e" && grep -qF "end-to-end encrypted" "$W/e" && ok "setup explains the alpha (even with the env var)" || bad "setup text: $(cat "$W/e")"

# setting chat up again (0.1.1, format-v1 8.5). A device registered but not on its account's signed list (cat's
# tablet waiting for approval) is left out of a new chat, said in one line, never fatal:
mk cat2 cat@example.com 'words:acorn zoom hurry mango'
hc cat2 setup --label tablet --join >/dev/null
t dan new cat@example.com; jhas '.type=="skipped" and .address=="cat@example.com"' && has '"type":"conversation"' && ok "dan's chat with cat leaves her unapproved tablet out, and starts" || bad "skipped: $(cat "$W/o")"
# bob sets chat up again on a fresh terminal (a new identity, the old devices' files gone): his old devices go
mk bobnew bob@example.com 'words:action zoom hurry mango'
t bobnew setup --label reinstall; [ "$(grep -c '"type":"removed-device"' "$W/o")" = 2 ] && ok "bob's new setup removes his two old devices from the relay" || bad "re-setup: $(cat "$W/o")"
t bob sync; c=$?; [ $c != 0 ] && ok "an old device of bob's is refused by the relay now (exit $c)" || bad "old device still accepted: $(cat "$W/o")"
t ann new bob@example.com; c=$?
[ $c = 4 ] && has 'the safety number with bob@example.com changed .*accept it first' && ok "a new chat with bob before accepting his new safety number says so (exit 4)" || bad "changed identity: $c $(cat "$W/o")"
t ann verify bob@example.com --accept-new-identity; jhas '.type=="identity-changed" and .accepted==true' && ok "ann accepts bob's new safety number" || bad "accept new identity: $(cat "$W/o")"
t ann members "$G"; jhas '.type=="stale-device" and .address=="bob@example.com"' && ! jhas '.type=="member" and .address=="bob@example.com"' && ok "ann's member view shows bob's old devices apart" || bad "members after re-setup: $(cat "$W/o")"
t ann ls --offline; jhas ".conversation==\"$G\" and .stale_devices==2" && ok "ls counts the old devices" || bad "ls stale: $(cat "$W/o")"
t ann remove-stale "$G"; jhas '.type=="committed" and (.removed|length)==2' && ok "remove-stale takes both out of the conversation" || bad "remove-stale: $(cat "$W/o")"
t ann remove-stale "$G"; has '"type":"stale-none"' && ok "a second remove-stale has nothing to do" || bad "remove-stale again: $(cat "$W/o")"
t ann add "$G" bob@example.com; has '"type":"committed"' && ok "ann adds bob's new device to the old conversation" || bad "add new bob: $(cat "$W/o")"
hc bobnew sync >/dev/null; hc bobnew accept "$G" >/dev/null
echo "welcome back bob" | hc ann send "$G" >/dev/null
t bobnew read "$G"; has "welcome back bob" && ok "bob's new device reads the old conversation from now on" || bad "bobnew read: $(cat "$W/o")"
G4=$(hc dan new bob@example.com | grep '^{' | jq -r 'select(.type=="conversation") | .conversation' | head -1)
echo "hello again bob" | hc dan send "$G4" >/dev/null
t bobnew read "$G4"; has "hello again bob" && ok "a third party's new chat reaches bob's new device" || bad "dan to bobnew: $(cat "$W/o")"
# an account whose only device the relay hands out is not on its list: refused, naming the person (exit 4)
mk eve eve@example.com 'words:acts zoom hurry mango'; hc eve setup >/dev/null
mk fay fay@example.com 'words:acorn acts hurry mango'; mk fay2 fay@example.com 'words:acorn acts hurry zoom'
F1=$(hc fay setup | grep '^{' | jq -r 'select(.type=="device") | .device'); hc fay2 setup --join >/dev/null
curl -s -X DELETE -H 'Authorization: Bearer fay@example.com' "http://127.0.0.1:$PORT/api/v1/chat/devices/$F1" >/dev/null
t eve new fay@example.com; c=$?
[ $c = 4 ] && has 'fay@example.com has not set chat up again on any current device' && ok "a person with no current device is named in plain words (exit 4)" || bad "no current device: $c $(cat "$W/o")"

# no plaintext in any file of the devices; modes
if grep -rqa "$CANARY" "$W"/ann "$W"/bob "$W"/bob2 "$W"/cat; then bad "the canary is in a file"; else ok "the canary is in none of the devices' files"; fi
if grep -rqa "Lunch crew" "$W"/ann "$W"/bob "$W"/bob2 "$W"/cat; then bad "a name in clear"; else ok "no conversation name in clear"; fi
[ "$(stat -c %a "$W/bob/store")" = 600 ] && [ "$(stat -c %a "$W/bob/device.secret")" = 600 ] && [ "$(stat -c %a "$W/bob")" = 700 ] && ok "store/device.secret 0600, the directory 0700" || bad "modes"
# the daily window's session secret lives in the kernel's user keyring: a hard lock takes it out again
hc ann lock >/dev/null 2>&1
exit $fail
