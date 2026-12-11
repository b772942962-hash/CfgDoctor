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
moon test                                            # run the test suite
moon run cmd/main --target native -- examples/broken.cfg   # diagnose a file
moon run cmd/main --target native -- --json examples/broken.cfg
moon run cmd/main --target native -- --fix examples/broken.cfg
moon run cmd/main --target native -- examples/          # batch-check a directory
moon run cmd/main --target native -- reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443
moon run cmd/main --target native -- --agent examples/broken.cfg
moon run cmd/main --target native -- diff examples/diff-before.cfg examples/diff-after.cfg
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
forwarding simulation below, and `diff-before.cfg`/`diff-after.cfg`
for semantic diff). Passing several files or a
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

## LLM/agent repair loop (`--agent`)

`--agent` emits a versioned structured diagnosis
(`cfgdoctor.agent/v1`) designed to be consumed by an LLM or agent:
summary counts, per-issue rule/severity/line/fix, whether `--fix`
can repair it safely (`auto_fixable`) or a decision is needed, and
the exact commands to auto-repair and to re-verify:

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
| `invalid-mask` | mask replaced with `255.255.255.0`, old mask noted |
| `duplicate-vlan` | later `vlan` line commented out |
| `acl-shadowed-entry` | unreachable entry commented out |
| `missing-description` | placeholder `description TODO: ...` inserted |
| `missing-hostname` | placeholder `hostname Router` prepended |
| `vlan-interface-undefined` | missing `vlan <id>` definition appended |

Issues that need a human decision (unreachable next hop, undefined
ACL reference, network/broadcast address, malformed IP, unbound ACL)
are **not** changed; they are listed in a trailing
`! CfgDoctor: unresolved` comment block. `--fix` is idempotent:
fixing an already-fixed config returns it unchanged.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No error-severity issues (warnings alone do not fail) |
| 1 | Error-severity issues found (with `--fix`: still present after repair); `reach` verdict is not `reachable`; `diff` found a regression (new error or lost flow) |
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
| `route-nexthop-unreachable` | error | Static-route next hop is on no connected subnet |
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
| `bgp-invalid-local-as` | error | `router bgp` with an invalid local AS |
| `bgp-invalid-neighbor` | error | BGP neighbor address is not valid IPv4 |
| `bgp-neighbor-no-remote-as` | error | BGP neighbor without remote-as can never establish |
| `bgp-neighbor-is-local` | error | BGP neighbor address is a local interface address |
| `bgp-ibgp-no-update-source` | warning | iBGP peer without update-source may flap |
| `bgp-network-not-in-table` | warning | Advertised BGP network matches no connected subnet/static route |

## Library API

```moonbit
let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
let report = @CfgDoctor.render_text(issues)   // human-readable
let json   = @CfgDoctor.render_json(issues)   // for editors / CI / agents
let fixed  = @CfgDoctor.fix_config(text)      // automatic repairs
let code   = @CfgDoctor.exit_code_for(issues) // 0 or 1, for CI
let agent  = @CfgDoctor.render_agent_json(issues, "router.cfg")
let table  = @CfgDoctor.build_routing_table(cfg)
let route  = @CfgDoctor.lookup_route(table, @CfgDoctor.parse_ipv4("8.8.8.8"))
let flow   = @CfgDoctor.simulate_reach(cfg, "192.168.1.50", "198.51.100.10", "tcp", 443)
let diff   = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])  // [] = auto probes
```

`diagnose_text` and `diagnose_json` combine parse + check + render.

## Project layout

- `types.mbt` — parsed-config data model (keeps source line numbers)
- `text.mbt` — tokenizing / parsing / JSON-escaping helpers
- `ip.mbt` — IPv4 and subnet-mask arithmetic
- `parse.mbt` — IOS-style config parser (hostname / interface / vlan / route / ACL / OSPF / BGP)
- `rules.mbt` — the 24 checks listed above
- `routing.mbt` — routing-table construction + longest-prefix match
- `reach.mbt` — forwarding simulation: ingress ACL, route recursion,
  egress ACL, explainable trace (text/JSON)
- `diff.mbt` — semantic diff: structure, RIB delta, issue delta,
  probe-flow impact (gained/lost/path-changed), regression gate
- `agent.mbt` — `--agent` structured diagnosis for LLM repair loops
- `report.mbt` — text/JSON reporters and exit-code mapping
- `fix.mbt` — `--fix` automatic repair rewriting
- `cli.mbt` — command-line argument parsing (unit-tested)
- `cmd/main/` — CLI entry point
- `examples/` — broken / clean / routing / reachability / diff samples

## Roadmap

Tracked in [Issues](https://github.com/b772942962-hash/CfgDoctor/issues):
per-rule switches, deeper OSPF/BGP checks, multi-device path
simulation, robustness/fuzz testing on malformed input.

## License

MIT
