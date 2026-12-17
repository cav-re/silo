#!/bin/sh
# Checks a desktop template end to end: imports a Windows disk built with
# AUTOLOGON=1 (build-media.sh) with --display, waits for its warm snapshot,
# creates from it, and checks the sandbox is at a logged-on desktop with no
# network prompt; then sets a new password with `burrow passwd`, shuts the
# sandbox down, boots it again and checks it logs on with that password.
#
# Screenshots land in $OUT for a look: the desktop, with no "Networks" flyout
# on the right and no lock screen.
#
# usage: autologon-test.sh NODE DISK [TEMPLATE]
# Environment: BURROW (the CLI, default burrow), DISPLAY_MODE (default
# 1280x800), OUT (default ./autologon-out), WARM_TIMEOUT (seconds, default
# 2400), KEEP (1 keeps the sandbox).
set -eu
node=$1
disk=$2
template=${3:-win-desktop}
b=${BURROW:-burrow}
mode=${DISPLAY_MODE:-1280x800}
out=${OUT:-./autologon-out}
mkdir -p "$out"
fail() { echo "FAIL: $*" >&2; exit 1; }
in_guest() { $b exec "$sbx" -- powershell.exe -NoProfile -NonInteractive -Command "$1"; }

$b templates import-disk --os windows --disk "$disk" --node "$node" --display "$mode" "$template"

echo "waiting for the warm snapshot"
deadline=$(( $(date +%s) + ${WARM_TIMEOUT:-2400} ))
shape=
while [ -z "$shape" ]; do
  row=$($b templates ls | awk -v t="$template" '$1 == t || index($1, t ":") == 1')
  case $row in *failed*) fail "warm snapshot failed: $row" ;; esac
  shape=$(printf '%s\n' "$row" | grep -oE '[0-9]+x[0-9]+' | grep -v "^${mode}$" | head -1 || true)
  [ -n "$shape" ] && break
  [ "$(date +%s)" -lt "$deadline" ] || fail "no warm snapshot after ${WARM_TIMEOUT:-2400}s"
  sleep 15
done
vcpus=${shape%x*}
mem=${shape#*x}
echo "warm at ${vcpus} vCPUs, ${mem} MiB"

t=$(date +%s)
sbx=$($b create --template "$template" --vcpus "$vcpus" --mem-mib "$mem" | awk '{print $1; exit}')
echo "created $sbx in $(( $(date +%s) - t ))s"
[ "${KEEP:-0}" = 1 ] || trap '$b rm "$sbx" >/dev/null 2>&1 || true' EXIT

check_desktop() {
  $b settle "$sbx" --quiet-ms 3000 --timeout-ms 120000 --out "$out/$1.png" || true
  in_guest "[bool](Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object UserName -like '*\\Administrator')" |
    grep -q True || fail "$1: no desktop shell runs as Administrator"
  in_guest "(Get-CimInstance Win32_ComputerSystem).UserName" | grep -qi administrator ||
    fail "$1: the console user is not Administrator"
  in_guest "Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff'" | grep -q True ||
    fail "$1: the new network prompt is on"
  in_guest "Get-NetConnectionProfile | Where-Object NetworkCategory -ne 'Public' | Measure-Object | ForEach-Object Count" | grep -q '^0' ||
    fail "$1: a network is not Public"
  in_guest "(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').DisableCAD" | grep -q '^1' ||
    fail "$1: Ctrl+Alt+Del is still required"
  in_guest "if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').PSObject.Properties.Name -contains 'DefaultPassword') { 'plain' } else { 'none' }" |
    grep -q '^none' || fail "$1: the logon password is in the registry in plain text"
  echo "$1: desktop up, no prompt (screenshot $out/$1.png)"
}

check_desktop warm-create

# A new password per sandbox, which the next boot logs on with.
pw=$($b passwd "$sbx" | tail -1)
[ -n "$pw" ] || fail "passwd printed no password"
$b shutdown "$sbx"
t=$(date +%s)
$b boot "$sbx"
echo "booted again in $(( $(date +%s) - t ))s"
deadline=$(( $(date +%s) + 600 ))
until in_guest "Get-Process explorer -ErrorAction SilentlyContinue | Select-Object -First 1 | ForEach-Object Name" 2>/dev/null | grep -qi explorer; do
  [ "$(date +%s)" -lt "$deadline" ] || fail "no desktop 600s after boot"
  sleep 10
done
check_desktop after-passwd-boot
echo "PASS"
