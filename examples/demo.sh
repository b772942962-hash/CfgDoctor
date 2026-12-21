#!/bin/sh
# CfgDoctor scripted walkthrough: diagnose -> reach -> path -> diff ->
# topology -> agent repair loop, on the bundled examples.
#
# Every step asserts its exit code and a key line of output, so this
# doubles as an end-to-end smoke test: if a step's verdict changes,
# the script fails loudly instead of demoing stale behaviour.
#
# Usage: sh examples/demo.sh            (builds the native binary)
#        CFGDOCTOR_BIN=/path/to/bin sh examples/demo.sh
set -u
cd "$(dirname "$0")/.." || exit 2

BIN="${CFGDOCTOR_BIN:-_build/native/debug/build/cmd/main/main.exe}"
if [ -z "${CFGDOCTOR_BIN:-}" ]; then
  export PATH="$HOME/.moon/bin:$PATH"
  echo "== building (moon build --target native) =="
  moon build --target native >/dev/null || { echo "BUILD FAILED"; exit 2; }
fi
[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
FAIL=0
STEP=0

# step <title> <expected-exit> <expected-substring> <args...>
step() {
  title="$1"; want_exit="$2"; want_text="$3"; shift 3
  STEP=$((STEP + 1))
  echo
  echo "--- step $STEP: $title"
  echo "\$ cfgdoctor $*"
  out="$("$BIN" "$@" 2>&1)"; code=$?
  echo "$out" | head -n 14
  lines="$(echo "$out" | wc -l)"
  [ "$lines" -gt 14 ] && echo "  ... ($lines lines total)"
  if [ "$code" -ne "$want_exit" ]; then
    echo "FAIL: exit $code, expected $want_exit"; FAIL=1
  fi
  case "$out" in
    *"$want_text"*) echo "ok: exit $code, found '$want_text'" ;;
    *) echo "FAIL: output missing '$want_text'"; FAIL=1 ;;
  esac
}

echo "CfgDoctor demo: one broken config, one packet, one change, one loop."

step "diagnose: 7 problems, each with line + fix" 1 "found 7 issue(s)" \
  examples/broken.cfg
step "diagnose: clean config passes the gate" 0 "no issues found" \
  examples/clean.cfg

step "reach: packet gets through, trace cites lines" 0 "reachability: reachable" \
  reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443
step "reach: same config, ACL kills the packet" 1 "blocked-by-acl" \
  reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.66 --proto tcp --dport 443
step "reach: no default route, packet has nowhere to go" 1 "reachability: no-route" \
  reach examples/reachability.cfg --from 192.168.1.50 --to 8.8.8.8

step "path: three devices, transit ACL evaluated, return verified" 0 "symmetric path" \
  path examples/path-r1.cfg examples/path-r2.cfg examples/path-r3.cfg \
  --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443 --return
step "path: partial topology is reported, not guessed" 1 "unknown-nexthop" \
  path examples/path-r1.cfg --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443
step "path: no static routes at all -- OSPF-learned routes carry it" 0 "ospf 192.168.3.0/24 via 10.0.12.2" \
  path examples/ospf-r1.cfg examples/ospf-r2.cfg examples/ospf-r3.cfg \
  --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443 --return
step "path: eBGP-originated LANs, AS path in the trace" 0 "ebgp 192.168.2.0/24 via 10.0.12.2 [AS 65002]" \
  path examples/bgp-r1.cfg examples/bgp-r2.cfg \
  --from 192.168.1.50 --to 192.168.2.50 --proto tcp --dport 443 --return

step "diff: failover looks fine textually, kills HTTPS semantically" 1 "[lost]" \
  diff examples/diff-before.cfg examples/diff-after.cfg

step "topology: each file clean alone..." 0 "no issues found" \
  examples/topology-r1.cfg
step "topology: ...together they disagree on OSPF area + BGP" 1 "topology-ospf-area-mismatch" \
  topology examples/topology-r1.cfg examples/topology-r2.cfg

step "topodiff: one area edit on R3, every LAN flow lost" 1 "route withdrawn: ospf 192.168.3.0/24" \
  topodiff examples/topodiff-before examples/topodiff-after

step "resilience: OSPF triangle reroutes around any single link failure" 0 "RESILIENT" \
  resilience examples/resilience-r1.cfg examples/resilience-r2.cfg examples/resilience-r3.cfg
step "resilience: the linear OSPF chain has two single points of failure" 1 "NOT RESILIENT (2 critical link(s)" \
  resilience examples/ospf-r1.cfg examples/ospf-r2.cfg examples/ospf-r3.cfg
step "resilience --devices: triangle loses only each dead box's own LAN" 0 "RESILIENT to any single tested link/device" \
  resilience examples/resilience-r1.cfg examples/resilience-r2.cfg examples/resilience-r3.cfg --devices
step "resilience --devices: chain middle router is a transit single point of failure" 1 "[CRITICAL] device R2" \
  resilience examples/ospf-r1.cfg examples/ospf-r2.cfg examples/ospf-r3.cfg --devices

# Agent repair loop: obligations open -> auto-fix -> re-verify.
# Only a fresh --agent run closes an obligation; what needs a human
# decision stays open instead of being guessed.
echo
echo "--- step $((STEP + 1)): agent loop: 7 obligations -> --fix -> 2 left, both need a decision"
STEP=$((STEP + 1))
"$BIN" --agent examples/broken.cfg > "$TMP/before.json"; code=$?
grep -q '"obligations_open": 7' "$TMP/before.json" \
  && echo "ok: --agent reports 7 open obligations (exit $code)" \
  || { echo "FAIL: expected 7 open obligations"; FAIL=1; }
"$BIN" --fix examples/broken.cfg > "$TMP/fixed.cfg"; code=$?
[ "$code" -eq 1 ] && grep -q "unresolved, needs a human decision" "$TMP/fixed.cfg" \
  && echo "ok: --fix applied safe repairs, listed the rest as unresolved (exit $code)" \
  || { echo "FAIL: --fix exit $code or no unresolved section"; FAIL=1; }
"$BIN" --agent "$TMP/fixed.cfg" > "$TMP/after.json"; code=$?
grep -q '"obligations_open": 2' "$TMP/after.json" \
  && grep -q '"auto_fixable": 0' "$TMP/after.json" \
  && echo "ok: re-verified: 2 obligations remain, 0 auto-fixable (exit $code)" \
  || { echo "FAIL: expected 2 obligations / 0 auto-fixable after fix"; FAIL=1; }
grep -o '"rule": "[^"]*"' "$TMP/after.json" | sort -u

echo
if [ "$FAIL" -eq 0 ]; then
  echo "DEMO OK: $STEP steps, all verdicts as expected."
else
  echo "DEMO FAILED: a verdict changed; update the demo or fix the regression."
fi
exit "$FAIL"
