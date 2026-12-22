#!/bin/sh
# Makes the Windows disk the namer's tests write to: a GPT disk with an EFI
# system partition and a basic data partition holding an NTFS volume with
# \Windows\System32\config's SYSTEM and SOFTWARE hives (as the hive tests
# build them), empty logs and a hiberfil.sys that is not hibernated. Run from
# the crate, as root, in a Debian container with --privileged for the FUSE
# mount that fills the volume:
#
#   cargo test -p burrow-diskread --lib write_fixture_hives -- --ignored
#     (with BURROW_HIVES_OUT=tests/fixtures/hives)
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm-slim \
#     sh /out/make-windows.sh
set -eu
apt-get update -qq && apt-get install -y -qq ntfs-3g gdisk >/dev/null
disk=/tmp/windows.img
truncate -s 8M "$disk"
sgdisk -n1:2048:+1M -t1:EF00 -n2:0:0 -t2:0700 "$disk" >/dev/null
start=$(sgdisk -i2 "$disk" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
end=$(sgdisk -i2 "$disk" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')
part=/tmp/part.ntfs
truncate -s $(( (end - start + 1) * 512 )) "$part"
mkntfs -q -F -Q -s 512 -c 4096 -p "$start" -H 255 -S 63 "$part"
mkdir /mnt/ntfs
ntfs-3g "$part" /mnt/ntfs
mkdir -p /mnt/ntfs/Windows/System32/config
cp /out/hives/SYSTEM /out/hives/SOFTWARE /mnt/ntfs/Windows/System32/config/
for hive in SYSTEM SOFTWARE; do
  : > "/mnt/ntfs/Windows/System32/config/$hive.LOG1"
  : > "/mnt/ntfs/Windows/System32/config/$hive.LOG2"
done
head -c 65536 /dev/zero > /mnt/ntfs/hiberfil.sys
umount /mnt/ntfs
dd if="$part" of="$disk" bs=512 seek="$start" conv=notrunc status=none
gzip -9 -c "$disk" > /out/windows.img.gz
rm -r /out/hives
