# CfgDoctor

Network configuration checker and repair advisor written in MoonBit.

CfgDoctor parses Cisco IOS-style configuration text, statically detects
common configuration mistakes, and reports each problem with its line
number plus a concrete fix suggestion. Beyond rule checking, it builds
the device's routing table and **simulates packet forwarding**
(longest-prefix match, next-hop recursion, ingress/egress ACL
evaluation), so reachability questions get an explainable trace
instead of a guess. It is the deterministic verification layer for
LLM/agent-based network configuration repair: a model proposes a
config, CfgDoctor checks it — and `--fix` applies the repairs that
are safe to automate.

## Quick start

Requires the [MoonBit toolchain](https://www.moonbitlang.com/download).

```bash
sh examples/demo.sh                                  # scripted self-verifying walkthrough (see DEMO.md)
moon test                                            # run the test suite
moon run cmd/main --target native -- examples/broken.cfg   # diagnose a file
moon run cmd/main --target native -- --json examples/broken.cfg
moon run cmd/main --target native -- --fix examples/broken.cfg
moon run cmd/main --target native -- examples/          # batch-check a directory
moon run cmd/main --target native -- reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443
moon run cmd/main --target native -- path examples/path-r1.cfg examples/path-r2.cfg examples/path-r3.cfg --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443
moon run cmd/main --target native -- --agent examples/broken.cfg
moon run cmd/main --target native -- --disable missing-description --severity missing-hostname=error examples/broken.cfg
moon run cmd/main --target native -- diff examples/diff-before.cfg examples/diff-after.cfg
moon run cmd/main --target native -- topology examples/topology-r1.cfg examples/topology-r2.cfg
moon run cmd/main --target native -- topodiff examples/topodiff-before examples/topodiff-after
moon run cmd/main --target native -- resilience examples/resilience-r1.cfg examples/resilience-r2.cfg examples/resilience-r3.cfg
moon run cmd/main --target native -- a.cfg b.cfg        # batch-check files
moon run cmd/main --target native -- --help
moon run cmd/main                                    # built-in broken sample
moon run cmd/main -- --clean                         # built-in clean sample
```

Sample output:

```
CfgDoctor found 7 issue(s):

[line 3] error (shutdown-with-ip): interface GigabitEthernet0/0 has address 192.168.1.1 but is shutdown
  fix: interface GigabitEthernet0/0
        no shutdown
...
```

Example inputs live in `examples/` (`broken.cfg`, `clean.cfg`,
`routing.cfg` with OSPF/BGP problems, and `reachability.cfg` for the
forwarding simulation below, `path-r1.cfg`/`path-r2.cfg`/`path-r3.cfg`
for the multi-device path simulation,
`ospf-r1.cfg`/`ospf-r2.cfg`/`ospf-r3.cfg` and
`bgp-r1.cfg`/`bgp-r2.cfg` for path over OSPF/BGP-learned routes
(no static routes), `diff-before.cfg`/`diff-after.cfg` for semantic diff, and
`topology-r1.cfg`/`topology-r2.cfg` for cross-device consistency). Passing several files or a
directory batch-checks them all and prints a per-file report plus a
summary; `--json` then emits `[{"file": ..., "issues": [...]}, ...]`.

## Reachability simulation (`reach`)

Rule checks answer "is this config well-formed?"; `reach` answers
"will this packet get through, and if not, where does it die?":

```bash
cfgdoctor reach examples/reachability.cfg \
  --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443
```

```
CfgDoctor reachability: reachable
  flow: 192.168.1.50 -> 198.51.100.10 proto tcp dport 443
  ingress interface GigabitEthernet0/0 (source in 192.168.1.0/24, line 4)
  inbound ACL LAN-IN on GigabitEthernet0/0: permit (line 16)
  route lookup 198.51.100.10 -> static 198.51.100.0/24 via 203.0.113.1 (line 22)
  recurse: resolve next hop 203.0.113.1
  route lookup 203.0.113.1 -> connected 203.0.113.0/30 via GigabitEthernet0/1 (line 9)
  outbound ACL WAN-OUT on GigabitEthernet0/1: permit (line 19)
  forward via GigabitEthernet0/1 to next hop 203.0.113.1
```

The simulation builds the routing table the device would actually
install (connected subnets from up interfaces — a shutdown interface
installs nothing — plus static routes), resolves the destination by
longest-prefix match, recurses through static next hops until a
connected egress interface is found, and evaluates ACLs first-match
with the implicit deny. Verdicts are `reachable`, `blocked-by-acl`
or `no-route`, each step cites the config line behind the decision,
and `--json` emits the same trace for tooling. Exit code is 0 when
reachable, 1 otherwise. `examples/reachability.cfg` demonstrates all
three verdicts.

## Multi-device path simulation (`path`)

`reach` simulates one device; `path` chains that simulation across
every supplied config until the packet is delivered or dies:

```bash
cfgdoctor path examples/path-r1.cfg examples/path-r2.cfg examples/path-r3.cfg \
  --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443
```

```
CfgDoctor path: delivered
  flow: 192.168.1.50 -> 192.168.3.50 proto tcp dport 443
  devices: R1 -> R2 -> R3
  source 192.168.1.50 is on a connected subnet of R1; the packet enters there
  R1 -> R2 via next hop 10.0.12.2 (enters on GigabitEthernet0/0)
  R2 -> R3 via next hop 10.0.23.2 (enters on GigabitEthernet0/0)
  R3: destination is directly connected or local via GigabitEthernet0/1; delivered
  [R2] reachable
    ingress interface GigabitEthernet0/0 (arrived from previous hop, line 4)
    inbound ACL TRANSIT-IN on GigabitEthernet0/0: permit (line 12)
    ...
```

The handoff between hops is address ownership: when a device
forwards to next hop N, the next device is the one whose up
interface owns N, and the packet enters it on that interface — so
**transit inbound ACLs are evaluated**, which single-device
simulation structurally cannot see (on R2 alone, the source is on
none of its subnets, so `reach` never consults TRANSIT-IN; in the
example, `--to 192.168.3.66` is blocked by exactly that ACL). Each
hop keeps its full forwarding trace with line numbers, and
`--json` emits `cfgdoctor.path/v1` (verdict, device chain, per-hop
ingress/egress/next-hop and traces) for agents and CI.

Each device forwards with its **full routing table**, including the
routes OSPF and BGP would learn from the other supplied configs —
`examples/ospf-r1.cfg`/`ospf-r2.cfg`/`ospf-r3.cfg` contain no static
routes at all, yet the LAN-to-LAN flow delivers both ways, and the
trace shows why: `route lookup 192.168.3.50 -> ospf 192.168.3.0/24
via 10.0.12.2 [area 0.0.0.0 cost 3]`. Likewise
`examples/bgp-r1.cfg`/`bgp-r2.cfg` deliver via `ebgp 192.168.2.0/24
via 10.0.12.2 [AS 65002]`. Route selection follows IOS: longest
prefix, then administrative distance (connected 0, static 1, eBGP
20, OSPF 110, iBGP 200), then metric — so a static route shadows an
OSPF route to the same prefix, while a longer OSPF prefix still
beats a static default. The forwarding consequence of a topology
fault is therefore visible in the same run: change R3's OSPF area
to 1 and the flow above reports `no-route` (no adjacency, LAN never
learned); delete one side's BGP `neighbor` statement and the
session never establishes. Model boundaries are listed under
Assumptions.

Where the configs alone do not determine the path, the verdict
says so instead of guessing: `no-ingress` (no supplied device has
the source on a connected subnet), `ambiguous-start` (several do —
the host's gateway choice is not in these configs),
`unknown-nexthop` (the next hop belongs to no supplied device:
supply its config, or the path leaves the modelled topology, e.g.
an ISP gateway), `ambiguous-nexthop` (several devices own the
next-hop address — a duplicate address across devices), and
`loop` (forwarding revisits a device, e.g. mutual default
routes). A link whose receiving side does not consider the sender
on-link under its own mask is flagged as a mask-mismatch warning,
since return traffic would break even though forward traffic
passes. Exit code is 0 only when `delivered`.

Add `--return` to also verify the reply flow (`--to` back to
`--from`, same protocol, destination port unspecified because it
is the sender's ephemeral port — port-pinned ACL entries therefore
do not match the reply, exactly as a lone `permit tcp any any
eq 443` really would block it without a reflexive/established
mechanism, which is not modelled). One-way delivery — request
arrives, reply dies — is reported as `return-<verdict>` (e.g.
`return-no-route`, `return-blocked-by-acl`) and exits 1; both
directions delivering via different device chains is delivered
but flagged as an asymmetric-path warning (stateful middleboxes
on only one direction will drop the flow), with `symmetric` in
the JSON. The JSON keeps the forward trace at top level and nests
the full return trace under `return`.

## Cross-device topology consistency (`topology`)

Single-file diagnosis cannot see disagreements *between* devices:
each of `examples/topology-r1.cfg` and `examples/topology-r2.cfg`
diagnoses clean alone, yet together they cannot form an OSPF
adjacency. `topology` compares every supplied config against the
others:

```bash
cfgdoctor topology examples/topology-r1.cfg examples/topology-r2.cfg
cfgdoctor topology r1.cfg r2.cfg r3.cfg --json   # cfgdoctor.topology/v1
```

```
CfgDoctor topology found 2 cross-device issue(s) across 2 device(s):

[R1 line 4] error (topology-ospf-area-mismatch): shared link R1 GigabitEthernet0/0 (10.0.0.1) runs OSPF area 0.0.0.0 but R2 GigabitEthernet0/0 (10.0.0.2) runs area 0.0.0.1; no adjacency will form on this link
  fix: align the area on both ends: network <link-subnet> <wildcard> area <agreed-area>
...
```

Checks: duplicate hostname / interface address / OSPF router-id
across devices; subnet-mask agreement on shared links (including
the asymmetric case where only one side sees the other on-link, so
return traffic is routed elsewhere); OSPF area agreement on shared
links (area decided by the most specific matching `network`
statement, `0` and `0.0.0.0` are the same area); and BGP neighbour
symmetry — `remote-as` must match the peer's own local AS, and the
peer must point back. A BGP neighbour owned by no supplied device
(an ISP peer) is outside the model and is not judged, and a missing
reciprocal statement is a warning because dynamic listen ranges are
not parsed. Rule options (`--disable`/`--only`/`--severity`) gate
topology findings exactly as in diagnosis. Exit code is 1 on any
error-severity finding, 0 when the supplied devices agree.

## Semantic diff (`diff`)

A text diff shows which lines moved; `diff` shows what the change
*does*. It compares two configs at four levels — structural changes
(interfaces, routes, ACL entries including pure reorders, which flip
first-match outcomes without adding or removing a line), the routing
table actually installed/withdrawn, rule issues introduced vs
resolved (matched by rule + message, so line movement alone is not
a change), and probe flows simulated through both configs:

```bash
cfgdoctor diff examples/diff-before.cfg examples/diff-after.cfg
cfgdoctor diff old.cfg new.cfg --flow 192.168.1.50>198.51.100.10/tcp/443
cfgdoctor diff old.cfg new.cfg --json   # cfgdoctor.diff/v1
```

```
Flow impact (2 changed of 2 probes):
  [path-changed] 192.168.1.50 -> 198.51.100.10 proto ip: reachable -> reachable (via GigabitEthernet0/1/203.0.113.1 -> GigabitEthernet0/2/198.51.100.1)
  [lost] 192.168.1.50 -> 198.51.100.10 proto tcp dport 443: reachable -> blocked-by-acl (via GigabitEthernet0/1/203.0.113.1 -> GigabitEthernet0/2/198.51.100.1)

Verdict: REGRESSION (1 introduced error(s)/lost flow(s))
```

Without `--flow`, probes are auto-derived: a representative host in
every host subnet (prefix ≤ /24, so WAN /30 links do not generate
"from the ISP gateway" noise) talking to a representative host in
every routed prefix — the default route is represented by
198.51.100.10, so losing the internet shows up as a lost flow — each
as generic IP and as tcp/443 so port ACLs are exercised. Explicit
`--flow src>dst[/proto[/dport]]` probes are repeatable and uncapped.

Exit code is 1 only on *regression* — a newly introduced
error-severity issue or a previously reachable flow now lost — and
0 for benign or improving changes, so `diff` works as a CI gate on
config changes and as the before/after check in an agent repair
loop (`summary.regressions == 0` in the JSON).

## Topology diff (`topodiff`)

`diff` compares two configs; `topodiff` compares two snapshots of a
whole topology — each a directory of config files (or one file),
devices matched by hostname. This is the change single-device diff
cannot see: in the bundled example the only edit is R3's OSPF area
0 -> 1. R3 still diagnoses clean and its own diff is benign, yet the
R2-R3 adjacency drops, R1's learned route to R3's LAN is withdrawn,
and every LAN-to-LAN flow dies:

```bash
cfgdoctor topodiff examples/topodiff-before examples/topodiff-after
cfgdoctor topodiff before/ after/ --flow 192.168.1.50>192.168.3.50/tcp/443
cfgdoctor topodiff before/ after/ --json   # cfgdoctor.topodiff/v1
```

```
Routing tables (4):
  - R1: route withdrawn: ospf 192.168.3.0/24 via 10.0.12.2 [area 0.0.0.0 cost 3]
  ...
Flow impact (4 changed of 4 probes):
  [lost] 192.168.1.50 -> 192.168.3.50 proto tcp dport 443: delivered -> no-route (R1 -> R2 -> R3 => R1)
  ...
Verdict: REGRESSION (5 introduced error(s)/lost flow(s))
```

It reports devices added/removed, per-device structural changes,
the full-table routing delta per device *including learned
OSPF/BGP routes* (best route per prefix only — a shadowed entry
that never forwards traffic is not a routing change), single- and
cross-device issues introduced vs resolved, and probe flows
simulated across the whole topology on both snapshots:
`lost` (delivered -> not), `gained`, `path-changed` (delivered both
ways over a different device chain, e.g. a redundant link removed),
`verdict-changed`. Without `--flow`, probes are auto-derived
LAN-to-LAN: a representative host in every host subnet (prefix
<= /24) of either snapshot talking to every other, as generic IP
and tcp/443, capped at 256. Exit code is 1 only on regression — a
newly introduced error-severity issue or a lost flow — so a
multi-device change window can be gated in CI from two config
snapshots. Rule options (`--disable`/`--only`/`--severity`) apply
to both snapshots.

## Single-link / single-device failure resilience (`resilience`)

`path` proves a flow gets through *now*; `resilience` asks
whether the redundancy on the diagram is real. It sweeps every
shared link in the supplied topology — a pair of up interfaces
on two devices that are mutually on-link — shutting both ends,
rebuilding every device's full table (including the OSPF/BGP
routes the remaining configs would learn from each other), and
re-simulating every probe flow the intact topology delivers:

```bash
cfgdoctor resilience examples/resilience-r1.cfg examples/resilience-r2.cfg examples/resilience-r3.cfg
cfgdoctor resilience r1.cfg r2.cfg r3.cfg --flow 192.168.1.50>192.168.2.50/tcp/443
cfgdoctor resilience r1.cfg r2.cfg r3.cfg --json   # cfgdoctor.resilience/v1
cfgdoctor resilience r1.cfg r2.cfg r3.cfg --devices  # also sweep device failures
```

```
Baseline: 12 of 12 probe flow(s) delivered in the intact topology
Links: 3 tested

[ok] R1 GigabitEthernet0/1 <-> R2 GigabitEthernet0/1 (10.0.12.0/30): all 12 delivered flow(s) survive
  [rerouted] 192.168.1.50 -> 192.168.2.50 proto ip: R1 -> R2 => R1 -> R3 -> R2
  ...
Verdict: RESILIENT to any single tested link failure
```

The bundled example is an OSPF triangle (exit 0, every failure
reroutes via the third router); the same command on the linear
`ospf-r1..r3` chain reports both links `[CRITICAL]` and exits
1. A link is critical when its failure loses at least one
baseline-delivered flow — including the case where a backup
path exists topologically but a transit ACL on it kills the
rerouted flow. Flows already undelivered in the intact topology
are counted in the baseline but never blamed on a link, and
with no delivered probes (or no shared links) the verdict is
`INCONCLUSIVE`, not resilient. Probes auto-derive LAN-to-LAN
(ip + tcp/443, cap 256) as in `topodiff`, or come from
repeatable `--flow`; at most 128 links are swept and the report
says so if more were discovered. With `--devices`, each device
is additionally removed in turn. A dead box inevitably orphans
the LANs attached only to it, so those losses are reported
separately as `[attached-lost]` — visible blast radius, not a
redundancy defect; a device is `[CRITICAL]` only when *transit*
traffic between other devices' LANs dies with it (in the OSPF
triangle no device is critical; in the linear chain the middle
router is). If another device also serves the orphaned subnet
(dual gateway), the loss counts as critical instead — that
redundancy was supposed to cover it. Shared-risk groups and
reconvergence transients are not modelled — the sweep judges
the reconverged steady state. Rule options are rejected, as in
`path`: this simulates forwarding, not rules.


## LLM/agent repair loop (`--agent`)

`--agent` emits a versioned structured diagnosis
(`cfgdoctor.agent/v1`) designed to be consumed by an LLM or agent:
summary counts, per-issue rule/severity/line/fix, whether `--fix`
can repair it safely (`auto_fixable`) or a decision is needed, an
**open-obligations list**, and the exact commands to auto-repair
and to re-verify. Each issue also becomes one obligation
(`obl-1`, `obl-2`, …) stating what must be cleared before the
repair may be called done: error-severity obligations are
`blocking`, warnings are advisory; `discharge_via` is
`auto_repair` when `--fix` can close it or `decision` when a
model/human must decide, and `requires` names the information
outside this single config that the decision needs (for example
`invalid-mask` requires the addressing plan, an unreachable next
hop requires topology/dynamic-routing state) instead of letting
the agent guess it. An obligation closes only when a fresh
`--agent` run no longer reports its issue — the agent cannot
close it by assertion; `summary.obligations_open` /
`summary.obligations_blocking` track the count:

```bash
cfgdoctor --agent router.cfg        # 1. diagnose (JSON)
cfgdoctor --fix router.cfg > fixed.cfg   # 2a. auto-repair what's safe
# 2b. the agent edits the remaining needs_decision issues itself,
#     using each issue's line + fix hint
cfgdoctor --agent fixed.cfg         # 3. verify; done when summary.errors == 0
cfgdoctor reach fixed.cfg --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443
                                    # 4. confirm the flow still passes
```

The deterministic checker stays in charge of "is it correct now?";
the model only proposes edits. That separation is the point: an
agent loop that grades its own homework with the same model that
wrote it will happily converge on a broken config.

## Automatic repair (`--fix`)

`--fix` prints the config with conservative automatic repairs applied;
everything else is left byte-for-byte intact. Review before applying
to a device.

| Rule | Automatic repair |
|---|---|
| `shutdown-with-ip` | `shutdown` becomes `no shutdown` |
| `duplicate-ip` | later address line commented out (original kept) |
| `duplicate-vlan` | later `vlan` line commented out |
| `acl-shadowed-entry` | unreachable entry commented out |
| `missing-description` | placeholder `description TODO: ...` inserted |
| `missing-hostname` | placeholder `hostname Router` prepended |
| `vlan-interface-undefined` | missing `vlan <id>` definition appended |

Issues that need a human decision (unreachable/looping next hop,
undefined ACL reference, network/broadcast address, malformed IP,
unbound ACL, and `invalid-mask` — the right mask comes from the
addressing plan, which a single config does not contain, so CfgDoctor
never guesses one; a guessed /24 would silently renumber the subnet)
are **not** changed; they are listed in a trailing
`! CfgDoctor: unresolved` comment block. `--fix` is idempotent:
fixing an already-fixed config returns it unchanged.

## Rule configuration (`--disable` / `--only` / `--severity`)

Teams gate CI on different subsets of the 35 rules, so the rule
set is configurable — uniformly across diagnosis, batch mode,
`--json`, `--agent`, `--fix` and `diff`:

```bash
cfgdoctor --disable missing-description,acl-unbound router.cfg
cfgdoctor --only shutdown-with-ip,duplicate-ip router.cfg
cfgdoctor --severity missing-hostname=error router.cfg   # promote
cfgdoctor --severity acl-unbound=off router.cfg          # = --disable
```

All three flags are repeatable and accept `--flag=value`. The
semantics are strict on purpose, so a typo cannot silently weaken
a gate: an unknown rule name, a rule that is both `--only` and
`--disable`, or two different severity overrides for one rule are
usage errors (exit 2). Severity overrides are real, not cosmetic:
they change the exit code, whether `diff` counts an introduced
issue as a regression, and whether an `--agent` obligation is
blocking. `--fix` respects the same configuration — a disabled
rule is neither repaired nor listed as unresolved, because the
operator has explicitly accepted it. The `--agent` document
records the gate it ran under (`rule_config`) and its
verify/fix commands reproduce the flags, so an agent cannot close
obligations by re-running under a relaxed gate and claiming the
default one passed. `reach`/`path`/`resilience` reject rule flags: they simulate
forwarding, not rules, and accepting them would be a silent no-op.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No error-severity issues (warnings alone do not fail) |
| 1 | Error-severity issues found (with `--fix`: still present after repair); `reach` verdict is not `reachable`; `path` verdict is not `delivered`; `diff`/`topodiff` found a regression (new error or lost flow); `topology` found an error-severity cross-device issue; `resilience` found a critical link/device (single failure loses a delivered transit flow) |
| 2 | Usage error or unreadable input file |

## CI integration

Gate config changes in GitHub Actions:

```yaml
name: config-check
on: [push, pull_request]
jobs:
  cfgdoctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install MoonBit
        run: |
          curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash
          echo "$HOME/.moon/bin" >> "$GITHUB_PATH"
      - name: Check configs
        run: |
          git clone https://github.com/b772942962-hash/CfgDoctor
          cd CfgDoctor
          moon run cmd/main --target native -- ../configs/router.cfg
```

A non-zero exit code fails the job when error-severity issues exist.

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| `shutdown-with-ip` | error | Interface has an address but is administratively down |
| `duplicate-ip` | error | Same address assigned to two interfaces |
| `invalid-ip` | error | Malformed IPv4 address |
| `invalid-mask` | error | Subnet mask with non-contiguous one-bits |
| `ip-is-network-address` | error | Interface address is the subnet network/broadcast address (/31, /32 exempt) |
| `route-nexthop-unreachable` | error | Static-route next hop is on no connected subnet and no other static route resolves it |
| `route-nexthop-loop` | error | Recursive next-hop resolution loops and never reaches a connected subnet |
| `acl-undefined-reference` | error | Interface applies an ACL that is never defined |
| `acl-shadowed-entry` | warning | ACL entry after `deny ip any any` can never match |
| `acl-unbound` | warning | ACL defined but applied to no interface |
| `duplicate-vlan` | warning | VLAN defined more than once |
| `vlan-interface-undefined` | warning | `interface Vlan<id>` without a matching `vlan <id>` |
| `missing-description` | warning | Addressed interface without a description |
| `missing-hostname` | warning | Configuration has no hostname |
| `ospf-missing-router-id` | warning | OSPF process without a stable router-id |
| `ospf-invalid-router-id` | error | OSPF router-id is not a valid IPv4 address |
| `ospf-duplicate-router-id` | error | Two OSPF processes share one router-id |
| `ospf-invalid-wildcard` | error | OSPF network wildcard mask is malformed (subnet mask pasted by mistake) |
| `ospf-network-no-interface` | warning | OSPF network statement matches no interface; no adjacency will form |
| `ospf-network-shutdown-only` | warning | OSPF network statement matches only shutdown interface(s); no adjacency until one is brought up |
| `bgp-invalid-local-as` | error | `router bgp` with an invalid local AS |
| `bgp-invalid-neighbor` | error | BGP neighbor address is not valid IPv4 |
| `bgp-neighbor-no-remote-as` | error | BGP neighbor without remote-as can never establish |
| `bgp-neighbor-is-local` | error | BGP neighbor address is a local interface address |
| `bgp-neighbor-unreachable` | error | No connected/static route covers the BGP neighbor (and no OSPF process could carry it); the session can never establish |
| `bgp-ebgp-not-connected` | warning | eBGP neighbor reached only via a static/default route, not a connected subnet; needs `ebgp-multihop` |
| `bgp-ibgp-no-update-source` | warning | iBGP peer without update-source may flap |
| `bgp-network-not-in-table` | warning | Advertised BGP network matches no connected subnet/static route |
| `topology-duplicate-hostname` | warning | Two supplied devices share one hostname (`topology` only) |
| `topology-duplicate-ip` | error | Same address configured on interfaces of two devices (`topology` only) |
| `topology-duplicate-ospf-router-id` | error | Two devices share one OSPF router-id (`topology` only) |
| `topology-subnet-mask-mismatch` | warning | Shared-link ends disagree on the subnet mask (`topology` only) |
| `topology-ospf-area-mismatch` | error | Shared-link ends run different OSPF areas; no adjacency (`topology` only) |
| `topology-bgp-remote-as-mismatch` | error | `remote-as` contradicts the peer device's local AS (`topology` only) |
| `topology-bgp-neighbor-not-reciprocated` | warning/error | Peer has no reciprocal neighbour statement (warning), or no BGP at all (error) (`topology` only) |

## Assumptions: when each verdict holds

CfgDoctor reads **one device's configuration text**. It has no
topology, no addressing plan, and no live device state, so every
verdict below states the condition it depends on. Where the config
alone cannot justify a conclusion, CfgDoctor reports and asks
instead of guessing.

- **Single-device view.** Checks see only what this config declares.
  A neighbor, subnet, or ACL that exists on another device but is
  not referenced here is invisible; conversely, "undefined" means
  undefined *in this file*, which is exactly the typo class these
  rules target.
- **Recursive static routes are legal.** `route-nexthop-unreachable`
  fires only when next-hop resolution — following other static
  routes by longest-prefix match, default route included — dead-ends
  without reaching a connected subnet. If the chain revisits a next
  hop, `route-nexthop-loop` fires instead. A route cannot resolve
  its own next hop, and shutdown interfaces install no connected
  route, so their subnets do not terminate a chain.
- **Dynamic routing is modeled across supplied configs, simplified.**
  In `path`, OSPF adjacencies form on shared links where both ends
  are up, mutually on-link, and in the same area; every
  OSPF-covered up interface subnet is originated and SPF runs with
  cost 1 per link (interface cost/bandwidth, passive-interface,
  stub/NSSA, filtering and ECMP are not modelled; a multi-area
  device transits between its areas). BGP sessions establish only
  when both sides point at each other with matching remote-as;
  eBGP also requires a directly connected neighbour (no
  `ebgp-multihop`), iBGP a neighbour reachable in the
  connected+static+OSPF table. Origination needs the exact prefix
  already in the local table; propagation is path-vector with
  AS-path loop prevention and iBGP split horizon, eBGP rewrites the
  next hop, iBGP keeps it (no next-hop-self), and best path is
  eBGP-before-iBGP then shortest AS path (no weight/local-pref/
  MED). Single-device checks still see one config only: a static
  next hop that only a dynamic route would resolve is reported
  unreachable there — read it as "not resolvable from this config
  alone" — and `reach`/`diff` on one file use connected+static
  only, since there is no peer to learn from.
- **Masks are never guessed.** `invalid-mask` is an error with no
  automatic repair and no suggested mask: the correct mask is a
  property of the addressing plan, not of the broken line, and
  substituting a conventional /24 would silently change the subnet
  boundary. The fix hint asks for the planned mask.
- **Automatic repair only where the repair is forced.**
  `--fix` rewrites a line only when the config itself determines
  the correction (un-shutdown an addressed interface, comment out
  a duplicate, insert a placeholder description/hostname, add a
  missing VLAN definition). Anything requiring outside knowledge —
  addressing plan, topology, intent — is left untouched and listed
  as unresolved. Placeholders (`hostname Router`, `description
  TODO: ...`) are marked as such and are meant to be renamed.
- **Reachability/diff simulate this device only.** `reach` walks
  ingress ACL -> route lookup (with next-hop recursion) -> egress
  ACL on the parsed config; it does not model the next device, NAT,
  policy routing, or dynamic-route state. `diff` probe verdicts
  inherit the same boundary. `path` extends the same simulation
  across the supplied devices, handing off by next-hop address
  ownership and forwarding with each device's full table
  (connected+static+OSPF+BGP, per the dynamic-routing bullet
  above); devices not supplied are outside the model
  (`unknown-nexthop`), and NAT/policy routing remain unmodelled on
  every hop. The same boundary applies to
  `bgp-neighbor-unreachable`: it only fires when no connected or
  static route covers the peer *and* the config has no OSPF
  process that could carry the peer address (the usual
  iBGP-loopback-via-IGP design); with OSPF present the checker
  stays silent rather than guess at IGP state, and
  `ebgp-multihop` is not parsed, so `bgp-ebgp-not-connected` is a
  warning naming that escape hatch.
- **`topology` treats the supplied files as one topology.** Two
  interfaces count as sharing a link when at least one side
  considers the other on-link, so configs from separate sites that
  reuse a private subnet must not be mixed into one run. An
  interface's OSPF area is read from its most specific matching
  `network` statement; equally specific statements naming different
  areas are not determined by the config alone and are left
  unjudged. Shutdown interfaces are skipped for link agreement
  (the down link is already reported per-device), and BGP
  neighbours outside the supplied set are never judged.
- **Warnings are audit heuristics, not errors.** Missing
  hostname/description, unbound ACL, iBGP without update-source and
  similar warnings flag configurations that work but are hard to
  operate; they never affect the exit code on their own (unless
  promoted with `--severity <rule>=error`).

## Library API

```moonbit nocheck
let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
let report = @CfgDoctor.render_text(issues)   // human-readable
let json   = @CfgDoctor.render_json(issues)   // for editors / CI / agents
let fixed  = @CfgDoctor.fix_config(text)      // automatic repairs
let code   = @CfgDoctor.exit_code_for(issues) // 0 or 1, for CI
let agent  = @CfgDoctor.render_agent_json(issues, "router.cfg")
let table  = @CfgDoctor.build_routing_table(cfg)
let route  = @CfgDoctor.lookup_route(table, @CfgDoctor.parse_ipv4("8.8.8.8"))
let flow   = @CfgDoctor.simulate_reach(cfg, "192.168.1.50", "198.51.100.10", "tcp", 443)
let path   = @CfgDoctor.simulate_path(devices, "192.168.1.50", "192.168.3.50", "tcp", 443) // devices: Array[DeviceCfg]
let both   = @CfgDoctor.simulate_bidirectional_path(devices, "192.168.1.50", "192.168.3.50", "tcp", 443) // + return flow
let topo   = @CfgDoctor.check_topology(devices)  // cross-device consistency findings
let diff   = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])  // [] = auto probes
let td     = @CfgDoctor.diff_topologies(before, after, []) // topology snapshots, [] = auto probes
let (gate, err) = @CfgDoctor.parse_rule_config(["acl-unbound"], [], ["missing-hostname=error"])
let gated  = @CfgDoctor.apply_rule_config(issues, gate)  // err != "" on bad specs
```

`diagnose_text` and `diagnose_json` combine parse + check + render.

## Project layout

- `types.mbt` — parsed-config data model (keeps source line numbers)
- `text.mbt` — tokenizing / parsing / JSON-escaping helpers
- `ip.mbt` — IPv4 and subnet-mask arithmetic
- `parse.mbt` — IOS-style config parser (hostname / interface / vlan / route / ACL / OSPF / BGP)
- `rules.mbt` — the 28 single-device checks listed above
- `topology.mbt` — cross-device consistency: duplicate identity,
  shared-link mask/OSPF-area agreement, BGP neighbour symmetry
- `routing.mbt` — routing-table construction + longest-prefix match
  (prefix, then administrative distance, then metric)
- `dynamic.mbt` — OSPF SPF and BGP path-vector route learning across
  the supplied configs, installed into each device's table for `path`
- `reach.mbt` — forwarding simulation: ingress ACL, route recursion,
  egress ACL, explainable trace (text/JSON)
- `path.mbt` — multi-device path simulation: next-hop-ownership
  handoffs, transit ACLs, loop/ambiguity verdicts, bidirectional
  (`--return`) one-way/asymmetry detection (text/JSON)
- `diff.mbt` — semantic diff: structure, RIB delta, issue delta,
  probe-flow impact (gained/lost/path-changed), regression gate
- `topodiff.mbt` — topology-level diff: snapshot comparison by
  hostname, learned-route delta, LAN-to-LAN probe impact
- `resilience.mbt` — single-link/device failure sweep: critical-link/device
  (single point of failure) detection with reroute reporting
- `agent.mbt` — `--agent` structured diagnosis for LLM repair loops
- `ruleconfig.mbt` — per-rule enable/disable/severity configuration
- `report.mbt` — text/JSON reporters and exit-code mapping
- `fix.mbt` — `--fix` automatic repair rewriting
- `cli.mbt` — command-line argument parsing (unit-tested)
- `cmd/main/` — CLI entry point
- `examples/` — broken / clean / routing / reachability / path / diff samples

## Robustness

Generated or corrupted configs must not hang the checker:
duplicate reporting is one issue per extra occurrence (not one
per pair — 1000 copies of `vlan 10` once produced ~500k issues
and the report was OOM-killed; it now reports 999 issues and a
20,000-line duplicate file diagnoses in ~0.1s), renderers and
`--fix` build output in linear time, and
`robustness_test.mbt` fuzzes the whole pipeline (parse, check,
render, agent JSON, reach, diff, fix idempotence) with
deterministic pseudo-random config-shaped garbage, control
characters, CRLF input and very long lines.

## Roadmap

Tracked in [Issues](https://github.com/b772942962-hash/CfgDoctor/issues).
The December-review demo is `examples/demo.sh` (scripted,
self-verifying walkthrough of diagnose -> reach/path -> diff ->
topology/topodiff/resilience -> agent repair loop on the bundled examples;
narration in [DEMO.md](DEMO.md)). Next candidate: a larger
real-world-style example topology combining OSPF+BGP+ACLs.

## License

MIT
