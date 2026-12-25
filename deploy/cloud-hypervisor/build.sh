#!/bin/sh
# Builds Cloud Hypervisor from a tag of Pixec's fork,
# https://github.com/cav-re/cloud-hypervisor, whose CAV.md describes the
# series it carries on top of the upstream release.
#
#   build.sh SOURCE TAG OUT
#
# SOURCE is the tag's source tarball (checksummed by the caller), TAG the tag,
# <release>-cav.<count>, and OUT where the static binary goes. Dependencies are
# fetched as the fork's Cargo.lock pins them.
#
# The binary reports the release's version followed by
# -burrow.<count>+<commit>.snapshot.<format>: the number of commits in the
# series, the first 8 hex digits of the tagged commit, which the tarball
# carries in cloud-hypervisor/cav-commit, and the snapshot format the build
# writes and reads. A snapshot restores only under a version of the same format.
set -eu
src=$1
tag=$2
out=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tar -xzf "$src" -C "$work"
tree=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'cloud-hypervisor-*')
expected="burrow.${tag##*-cav.}+$(cut -c1-8 "$tree/cloud-hypervisor/cav-commit")"

target=$(uname -m)-unknown-linux-musl
(cd "$tree" && cargo build --release --locked --target "$target" --bin cloud-hypervisor)
install -m 0755 "$tree/target/$target/release/cloud-hypervisor" "$out"

reported=$("$out" --version | head -n 1)
case "$reported" in
  *"-$expected.snapshot."[0-9]*) echo "$reported" ;;
  *) echo "built $reported, expected a version ending -$expected.snapshot.<format>" >&2; exit 1 ;;
esac
