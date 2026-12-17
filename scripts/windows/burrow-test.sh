#!/usr/bin/env bash
# End-to-end test of a Windows template through burrow, timing each step:
# a warm create, exec, fork, stop/start, snapshot and a create from it.
# Checks that a file survives every copy, that each sandbox has a
# MachineGuid of its own and keeps it across stop/start, that the clock is
# right after a restore, and that the network answers.
#
#   scripts/windows/burrow-test.sh
#
# Configuration, all optional:
#   BURROW            the CLI (default: burrow on PATH)
#   BURROW_API_KEY    passed through to the CLI
#   TEMPLATE          the Windows template (default: win2022)
#   VCPUS, MEM_MIB    the shape (default: 2 and 4096, the Windows minimum)
#   WARM_WAIT         seconds to wait for the shape to be warm (default: 900)
#   KEEP              set to keep the sandboxes and snapshot afterwards
set -euo pipefail

burrow="${BURROW:-burrow}"
template="${TEMPLATE:-win2022}"
vcpus="${VCPUS:-2}"
mem="${MEM_MIB:-4096}"
warm_wait="${WARM_WAIT:-900}"
sandboxes=()
snapshot=""

step() { echo "--- $*"; }
fail() {
	echo "FAIL: $*" >&2
	exit 1
}
now() { date +%s.%N; }
since() { echo "$(now) - $1" | bc; }
guest() { "$burrow" exec "$1" -- "${@:2}" | tr -d '\r'; }
guid() { guest "$1" reg query 'HKLM\SOFTWARE\Microsoft\Cryptography' /v MachineGuid | awk '/MachineGuid/ {print $3}'; }
check() {
	local id="$1" ver marker skew gateway
	ver="$(guest "$id" cmd /c ver)"
	[[ "$ver" == *"Microsoft Windows"* ]] || fail "$id: cmd /c ver printed '$ver'"
	echo "    $(echo "$ver" | grep 'Microsoft Windows')"
	marker="$(guest "$id" cmd /c type 'C:\burrow-test.txt')"
	[[ "$marker" == *burrow-test* ]] || fail "$id: the file written before the copy is gone"
	skew="$(guest "$id" powershell -NoProfile -Command '[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()')"
	skew=$((skew - $(date +%s)))
	[ "${skew#-}" -le 5 ] || fail "$id: guest clock is ${skew}s off"
	gateway="$(guest "$id" powershell -NoProfile -Command '(Get-NetIPConfiguration).IPv4DefaultGateway.NextHop' | head -1)"
	guest "$id" ping -n 1 -w 2000 "$gateway" >/dev/null || fail "$id: gateway $gateway does not answer"
	echo "    clock skew ${skew}s, gateway $gateway answers, MachineGuid $(guid "$id")"
}
create() {
	local id
	id="$("$burrow" create --template "$template" --vcpus "$vcpus" --mem-mib "$mem" "$@" | head -1 | awk '{print $1}')"
	sandboxes+=("$id")
	echo "$id"
}

cleanup() {
	[ -n "${KEEP:-}" ] && return
	for id in "${sandboxes[@]}"; do "$burrow" rm "$id" >/dev/null 2>&1 || true; done
	[ -z "$snapshot" ] || "$burrow" snapshot rm "$snapshot" >/dev/null 2>&1 || true
}
trap cleanup EXIT

shape="${vcpus}x${mem}"
is_warm() { "$burrow" templates show "$template" | grep -qE "^ +warm on .* at $shape\$"; }
if ! is_warm; then
	step "no warm snapshot at $shape; a cold create asks for one"
	t=$(now)
	id="$(create)"
	echo "    cold create $id: $(since "$t")s"
	"$burrow" rm "$id" >/dev/null
	step "waiting up to ${warm_wait}s for $template to be warm at $shape"
	deadline=$(($(date +%s) + warm_wait))
	until is_warm; do
		[ "$(date +%s)" -lt "$deadline" ] || fail "$template is not warm at $shape: $("$burrow" templates show "$template")"
		sleep 10
	done
fi

step "warm create"
t=$(now)
source="$(create)"
echo "    $source: $(since "$t")s"
guest "$source" cmd /c 'echo burrow-test> C:\burrow-test.txt'
check "$source"
source_guid="$(guid "$source")"

step "fork"
t=$(now)
child="$("$burrow" fork "$source" | awk '{print $1}')"
sandboxes+=("$child")
echo "    $child: $(since "$t")s"
check "$child"
[ "$(guid "$child")" != "$source_guid" ] || fail "the fork kept its source's MachineGuid"

step "stop and start"
t=$(now)
"$burrow" stop "$source" >/dev/null
echo "    stop: $(since "$t")s"
t=$(now)
"$burrow" start "$source" >/dev/null
echo "    start: $(since "$t")s"
check "$source"
[ "$(guid "$source")" = "$source_guid" ] || fail "stop and start changed the MachineGuid"

step "snapshot"
t=$(now)
snapshot="$("$burrow" snapshot create "$source" | awk '{print $1}')"
echo "    $snapshot: $(since "$t")s"

step "create from the snapshot"
t=$(now)
restored="$("$burrow" create --snapshot "$snapshot" --require-memory | head -1 | awk '{print $1}')"
sandboxes+=("$restored")
echo "    $restored: $(since "$t")s"
check "$restored"
[ "$(guid "$restored")" != "$source_guid" ] || fail "the restore kept its source's MachineGuid"

step "ok"
