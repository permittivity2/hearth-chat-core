#!/bin/bash
# The iOS library: hearth-chat-ffi as a static library for ios-arm64 (iPhones, iPads), ios-arm64-simulator and
# x86_64 simulator (one fat simulator slice), wrapped as HearthChatFFI.xcframework with the C header and module map,
# zipped reproducibly; and the Swift package `HearthChat` (the generated Swift over the XCFramework) for SwiftPM.
#   tools/build-ios.sh OUT_DIR     (macOS with Xcode; tools/mobile-env.sh rust)
# OUT_DIR gets:
#   HearthChatFFI.xcframework.zip         what an app pins: binaryTarget(url:checksum:), the checksum in CHECKSUM
#   HearthChat-swiftpm-<v>.zip            a ready package (Package.swift with a local binaryTarget, Sources, Tests)
#   HearthChat/                           the same, unzipped (swift test / xcodebuild test run there)
#   SHA256SUMS, SIZES, CHECKSUM
# No code signing (a static library is signed with the app that links it); no login keychain needed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${1:?OUT_DIR}"
OUT=$(cd "$1" && pwd)
cd "$HERE"
[ "$(uname -s)" = Darwin ] || { echo "build-ios.sh runs on macOS (Xcode)" >&2; exit 1; }
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1767225600)}
export TZ=UTC
export IPHONEOS_DEPLOYMENT_TARGET=17.0 # = hearth-ios's deployment target
export RUSTFLAGS="--remap-path-prefix=$HERE=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
# the archives rustc writes carry no time stamps; ranlib/libtool are asked not to add any either
export ZERO_AR_DATE=1

# only the static library: with the crate's other types (rlib, cdylib) beside it the archive keeps every crate's
# object with its embedded LLVM bitcode (~51 MB); alone it is one LTO object (~11 MB) and no bitcode
for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  cargo rustc --locked --release --target "$t" -p hearth-chat-ffi --crate-type staticlib >&2
done
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
tools/build-bindings.sh "$W/bind" >/dev/null

mkdir -p "$W/headers" "$W/sim" "$W/dev"
cp "$W/bind/swift/HearthChatFFI.h" "$W/headers/"
cp "$W/bind/swift/HearthChatFFI.modulemap" "$W/headers/module.modulemap"
cp target/aarch64-apple-ios/release/libhearth_chat_ffi.a "$W/dev/libhearth_chat_ffi.a"
lipo -create target/aarch64-apple-ios-sim/release/libhearth_chat_ffi.a target/x86_64-apple-ios/release/libhearth_chat_ffi.a \
  -output "$W/sim/libhearth_chat_ffi.a"
rm -rf "$W/HearthChatFFI.xcframework"
xcodebuild -create-xcframework \
  -library "$W/dev/libhearth_chat_ffi.a" -headers "$W/headers" \
  -library "$W/sim/libhearth_chat_ffi.a" -headers "$W/headers" \
  -output "$W/xcf/HearthChatFFI.xcframework" >&2
# xcodebuild lists the two slices in either order from one run to the next: the same content, written in one order
X="$W/xcf/HearthChatFFI.xcframework"
[ -f "$X/ios-arm64/libhearth_chat_ffi.a" ] && [ -f "$X/ios-arm64_x86_64-simulator/libhearth_chat_ffi.a" ] || { echo "unexpected XCFramework layout" >&2; exit 1; }
slice() { # id archs variant
  printf '\t\t<dict>\n\t\t\t<key>BinaryPath</key>\n\t\t\t<string>libhearth_chat_ffi.a</string>\n\t\t\t<key>HeadersPath</key>\n\t\t\t<string>Headers</string>\n'
  printf '\t\t\t<key>LibraryIdentifier</key>\n\t\t\t<string>%s</string>\n\t\t\t<key>LibraryPath</key>\n\t\t\t<string>libhearth_chat_ffi.a</string>\n' "$1"
  printf '\t\t\t<key>SupportedArchitectures</key>\n\t\t\t<array>\n'
  for a in $2; do printf '\t\t\t\t<string>%s</string>\n' "$a"; done
  printf '\t\t\t</array>\n\t\t\t<key>SupportedPlatform</key>\n\t\t\t<string>ios</string>\n'
  [ -z "$3" ] || printf '\t\t\t<key>SupportedPlatformVariant</key>\n\t\t\t<string>%s</string>\n' "$3"
  printf '\t\t</dict>\n'
}
{
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
  printf '<plist version="1.0">\n<dict>\n\t<key>AvailableLibraries</key>\n\t<array>\n'
  slice ios-arm64 "arm64" ""
  slice ios-arm64_x86_64-simulator "arm64 x86_64" simulator
  printf '\t</array>\n\t<key>CFBundlePackageType</key>\n\t<string>XFWK</string>\n\t<key>XCFrameworkFormatVersion</key>\n\t<string>1.0</string>\n</dict>\n</plist>\n'
} >"$X/Info.plist"
plutil -lint "$X/Info.plist" >&2
rm -f "$OUT/HearthChatFFI.xcframework.zip"
tools/rzip.sh "$W/xcf" "$OUT/HearthChatFFI.xcframework.zip"
CHECKSUM=$(swift package compute-checksum "$OUT/HearthChatFFI.xcframework.zip")
echo "$CHECKSUM" >"$OUT/CHECKSUM"

# the Swift package: the generated Swift as the HearthChat target over the binary target, and the simulator test
P="$OUT/HearthChat"
rm -rf "$P"
mkdir -p "$P/Sources/HearthChat" "$P/Tests/HearthChatTests"
cp "$W/bind/swift/HearthChat.swift" "$P/Sources/HearthChat/"
cp tests/swift/ScenarioTests.swift "$P/Tests/HearthChatTests/"
cp -R "$W/xcf/HearthChatFFI.xcframework" "$P/"
cp LICENSE-APACHE LICENSE-MIT "$P/"
cat >"$P/Package.swift" <<EOF
// swift-tools-version:5.9
// HearthChat $VERSION: hearth-chat-core for iOS (generated by tools/build-ios.sh). An app pins the released
// XCFramework instead of this local path:
//   .binaryTarget(name: "HearthChatFFI", url: "<release asset URL of HearthChatFFI.xcframework.zip>",
//                 checksum: "$CHECKSUM")
import PackageDescription

let package = Package(
    name: "HearthChat",
    platforms: [.iOS(.v17)],
    products: [.library(name: "HearthChat", targets: ["HearthChat"])],
    targets: [
        .binaryTarget(name: "HearthChatFFI", path: "HearthChatFFI.xcframework"),
        .target(name: "HearthChat", dependencies: ["HearthChatFFI"], path: "Sources/HearthChat"),
        .testTarget(name: "HearthChatTests", dependencies: ["HearthChat"], path: "Tests/HearthChatTests"),
    ]
)
EOF
tools/rzip.sh "$P" "$W/pkg.zip"
mv "$W/pkg.zip" "$OUT/HearthChat-swiftpm-$VERSION.zip"

cd "$OUT"
sz() { stat -f %z "$1"; }
{
  echo "$(sz HearthChatFFI.xcframework.zip)  HearthChatFFI.xcframework.zip"
  echo "$(sz HearthChat-swiftpm-$VERSION.zip)  HearthChat-swiftpm-$VERSION.zip"
  for a in HearthChat/HearthChatFFI.xcframework/*/libhearth_chat_ffi.a; do echo "$(sz "$a")  ${a#HearthChat/}"; done
} >SIZES
shasum -a 256 HearthChatFFI.xcframework.zip "HearthChat-swiftpm-$VERSION.zip" HearthChat/HearthChatFFI.xcframework/*/libhearth_chat_ffi.a \
  HearthChat/Sources/HearthChat/HearthChat.swift >SHA256SUMS
cat SHA256SUMS
echo "swiftpm checksum: $CHECKSUM"
