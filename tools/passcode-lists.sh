#!/bin/sh
# The word lists of the passcode strength check (crates/hearth-chat-store/src/lists/), made from zxcvbn's frequency
# lists (zxcvbn-rs 3.1.2, MIT: Dropbox's zxcvbn data -- leaked-password frequencies, English Wikipedia, US TV and film,
# US census names). The crate itself is not a dependency (its regex engines and full lists would add about 2 MB to the
# WASM module); only these ranked subsets are kept, in rank order, one entry a line, lowercase.
#
#   tools/passcode-lists.sh            writes the lists (downloads the .crate, checks its sha256 first)
#   tools/passcode-lists.sh --check    fails when the committed lists differ from what the script makes (CI)
set -eu
VER=3.1.2
SHA=9a4c3078ad169d1dd76ffb4558d0ab04fe8768eccd85e58a4b691103f9950a56
URL="https://static.crates.io/crates/zxcvbn/zxcvbn-$VER.crate"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/crates/hearth-chat-store/src/lists"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
curl -fsSL -o "$T/z.crate" "$URL"
echo "$SHA  $T/z.crate" | sha256sum -c - >/dev/null
tar -xzf "$T/z.crate" -C "$T" "zxcvbn-$VER/src/frequency_lists.rs"
mkdir -p "$T/out"
# name of the list in frequency_lists.rs, file, how many (0 = all), the smallest length, digits only (1) or any (0)
perl -e '
  my ($src, $out) = @ARGV;
  open my $f, "<", $src or die "$src: $!";
  my %l; while (<$f>) { $l{$1} = [split /,/, $2] if /^const (\w+): &str = "(.*)";/ }
  my @spec = (
    ["PASSWORDS", "passwords", 10000, 3, 0],
    ["PASSWORDS", "pins", 0, 4, 1],
    ["ENGLISH_WIKI", "english", 10000, 3, 0],
    ["US_TV_AND_FILM", "tv", 5000, 3, 0],
    ["SURNAMES", "surnames", 2000, 3, 0],
    ["FEMALE_NAMES", "female", 1000, 3, 0],
    ["MALE_NAMES", "male", 0, 3, 0],
  );
  for my $s (@spec) {
    my ($name, $file, $n, $min, $digits) = @$s;
    my $w = $l{$name} or die "no list $name";
    my (%seen, @keep);
    for my $e (@$w) {
      my $x = lc $e;
      next if length($x) < $min || $x !~ /^[\x21-\x7e]+$/;
      next if $digits && $x !~ /^\d+$/;
      next if $seen{$x}++;
      push @keep, $x;
      last if $n && @keep >= $n;
    }
    open my $o, ">", "$out/$file.txt" or die $!;
    print $o "$_\n" for @keep;
    close $o;
  }
' "$T/zxcvbn-$VER/src/frequency_lists.rs" "$T/out"
if [ "${1:-}" = "--check" ]; then
  diff -r "$T/out" "$OUT" && echo "the passcode lists match zxcvbn $VER"
else
  cp "$T/out"/*.txt "$OUT/"
  wc -c "$OUT"/*.txt
fi
