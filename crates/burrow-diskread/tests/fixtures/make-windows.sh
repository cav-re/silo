#!/bin/sh
# Makes the Windows disk the namer's and the agent installer's tests write
# to: a GPT disk with an EFI system partition and a basic data partition
# holding an NTFS volume with \Windows\System32\config's SYSTEM and SOFTWARE
# hives (as the hive tests build them), empty logs, a hiberfil.sys that is
# not hibernated, a driver store holding the virtio-vsock and network
# drivers, and free file records, as a volume that has held more files has.
# Run from the crate, as root, in a Debian container with --privileged for
# the FUSE mount that fills the volume:
#
#   cargo test -p burrow-diskread --lib write_fixture_hives -- --ignored
#     (with BURROW_HIVES_OUT=tests/fixtures/hives)
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm-slim \
#     sh /out/make-windows.sh
set -eu
apt-get update -qq && apt-get install -y -qq ntfs-3g gdisk >/dev/null
disk=/tmp/windows.img
truncate -s 16M "$disk"
sgdisk -n1:2048:+1M -t1:EF00 -n2:0:0 -t2:0700 "$disk" >/dev/null
start=$(sgdisk -i2 "$disk" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')
end=$(sgdisk -i2 "$disk" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')
part=/tmp/part.ntfs
truncate -s $(( (end - start + 1) * 512 )) "$part"
mkntfs -q -F -Q -s 512 -c 4096 -p "$start" -H 255 -S 63 "$part"
mkdir /mnt/ntfs
# With permissions, files take a security id, as on a volume Windows made.
ntfs-3g -o permissions "$part" /mnt/ntfs
chmod 755 /mnt/ntfs
config=/mnt/ntfs/Windows/System32/config
mkdir -p "$config"
cp /out/hives/SYSTEM /out/hives/SOFTWARE "$config/"
for hive in SYSTEM SOFTWARE; do
  : > "$config/$hive.LOG1"
  : > "$config/$hive.LOG2"
done
store=/mnt/ntfs/Windows/System32/DriverStore/FileRepository
for driver in netkvm.inf_amd64_6a1f2b3c4d5e6f70 viostor.inf_amd64_0f1e2d3c4b5a6978 \
  viosock.inf_amd64_8899aabbccddeeff; do
  mkdir -p "$store/$driver"
  : > "$store/$driver/${driver%%_*}"
done
mkdir /mnt/ntfs/scratch
for n in $(seq 1 400); do : > "/mnt/ntfs/scratch/$n"; done
rm -r /mnt/ntfs/scratch
head -c 65536 /dev/zero > /mnt/ntfs/hiberfil.sys
umount /mnt/ntfs
dd if="$part" of="$disk" bs=512 seek="$start" conv=notrunc status=none
gzip -9 -c "$disk" > /out/windows.img.gz
rm -r /out/hives
