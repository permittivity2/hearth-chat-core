#!/bin/bash
# packaging/deb/build-deb.sh BINARY OUTDIR -- hearth-chat_<version>_<arch>.deb from a release build of hearth-chat
# (cargo build --locked --release -p hearth-chat-cli, rust-toolchain.toml's toolchain). The core's CI runs it in the
# `deb` job and attaches the package to the GitHub release of a tag hearth-chat-v<version>; the hearth release script
# (contrib/chat/fetch-hearth-chat-deb.sh in the hearth repo) downloads it by tag, checks its sha256 against the
# release's SHA256SUMS and the pinned value, and puts it into the apt repo. Reproducible: every timestamp is
# SOURCE_DATE_EPOCH (the last commit's), owners root, gzip -n.
set -euo pipefail
BIN=${1:?binary}; OUT=${2:?outdir}
HERE=$(cd "$(dirname "$0")" && pwd); TOP=$(cd "$HERE/../.." && pwd)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$TOP/Cargo.toml" | head -1)
ARCH=$(dpkg --print-architecture)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$TOP" log -1 --format=%ct)}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
P="$W/pkg"
# off PATH: /usr/bin/hearth-chat is hearthd's relay daemon (the chat feature's, since hearthd 0.126.0), so this program
# lives in /usr/libexec/hearth-chat/ and hearth-cli's chat commands (python3-hearth-chat) look for it there
install -d "$P/DEBIAN" "$P/usr/libexec/hearth-chat" "$P/usr/share/man/man1" "$P/usr/share/doc/hearth-chat"
install -m 0755 "$BIN" "$P/usr/libexec/hearth-chat/hearth-chat"
gzip -9n -c "$HERE/hearth-chat.1" > "$P/usr/share/man/man1/hearth-chat.1.gz"
install -m 0644 "$HERE/copyright" "$P/usr/share/doc/hearth-chat/copyright"
sed "s/@VERSION@/$VERSION/; s/@DATE@/$(date -u -R -d "@$SOURCE_DATE_EPOCH")/" "$HERE/changelog.in" | gzip -9n > "$P/usr/share/doc/hearth-chat/changelog.gz"
# the shared libraries it needs (libc only: rustls/ring are linked in)
mkdir -p "$W/src/debian"; printf 'Source: hearth-chat\n\nPackage: hearth-chat\nArchitecture: any\n' > "$W/src/debian/control"
DEPS=$(cd "$W/src" && dpkg-shlibdeps -O "$P/usr/libexec/hearth-chat/hearth-chat" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
SIZE=$(du -sk --exclude=DEBIAN "$P" | cut -f1)
cat > "$P/DEBIAN/control" <<CONTROL
Package: hearth-chat
Version: $VERSION
Architecture: $ARCH
Maintainer: Silver Linings LLC <hearth@silverliningsllc.com>
Installed-Size: $SIZE
Depends: $DEPS
Section: net
Priority: optional
Homepage: https://projects.silverliningsllc.com/
Description: Hearth Chat client for the terminal (end-to-end encrypted)
 hearth-chat is the command-line client of Hearth Chat, the end-to-end
 encrypted chat of a Hearth realm (MLS, RFC 9420, through hearth-chat-core).
 The realm's server only ever holds ciphertext. The device's state is kept in
 a store encrypted under a device key that setup makes and keeps in the
 keyring (or a 0600 file); nothing is typed.
 .
 hearth-cli's chat commands (package python3-hearth-chat) drive it; it also
 runs on its own. Alpha software.
CONTROL
find "$P" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
chmod -R go-w "$P"
mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$P" "$OUT/hearth-chat_${VERSION}_${ARCH}.deb" >/dev/null
echo "$OUT/hearth-chat_${VERSION}_${ARCH}.deb"
