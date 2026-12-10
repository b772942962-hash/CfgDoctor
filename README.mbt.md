# CfgDoctor

Network configuration checker and repair advisor written in MoonBit.

CfgDoctor parses Cisco IOS-style configuration text, statically detects
common configuration mistakes, and reports each problem with its line
number plus a concrete fix suggestion. It is the deterministic
verification layer for LLM/agent-based network configuration repair:
a model proposes a config, CfgDoctor checks it.

## Quick start

Requires the [MoonBit toolchain](https://www.moonbitlang.com/download).

```bash
moon test                 # run the test suite
moon run cmd/main         # diagnose the built-in broken sample
moon run cmd/main -- --json   # same, machine-readable JSON
moon run cmd/main -- --clean  # diagnose the built-in clean sample
```

Sample output:

```
CfgDoctor found 7 issue(s):

[line 3] error (shutdown-with-ip): interface GigabitEthernet0/0 has address 192.168.1.1 but is shutdown
  fix: interface GigabitEthernet0/0
        no shutdown
...
```

Example inputs live in `examples/broken.cfg` and `examples/clean.cfg`
(the same configs the CLI demo embeds).

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| `shutdown-with-ip` | error | Interface has an address but is administratively down |
| `duplicate-ip` | error | Same address assigned to two interfaces |
| `invalid-ip` | error | Malformed IPv4 address |
| `invalid-mask` | error | Subnet mask with non-contiguous one-bits |
| `route-nexthop-unreachable` | error | Static-route next hop is on no connected subnet |
| `acl-shadowed-entry` | warning | ACL entry after `deny ip any any` can never match |
| `acl-unbound` | warning | ACL defined but applied to no interface |
| `duplicate-vlan` | warning | VLAN defined more than once |
| `missing-description` | warning | Addressed interface without a description |

## Library API

```moonbit
let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
let report = @CfgDoctor.render_text(issues)   // human-readable
let json   = @CfgDoctor.render_json(issues)   // for editors / CI / agents
```

`diagnose_text` and `diagnose_json` combine the two steps.

## Project layout

- `types.mbt` — parsed-config data model (keeps source line numbers)
- `text.mbt` — tokenizing / parsing / JSON-escaping helpers
- `ip.mbt` — IPv4 and subnet-mask arithmetic
- `parse.mbt` — IOS-style config parser (interface / vlan / route / ACL)
- `rules.mbt` — the checks listed above
- `report.mbt` — text and JSON reporters
- `cmd/main/` — CLI demo entry point
- `examples/` — broken and clean sample configurations

## License

MIT
