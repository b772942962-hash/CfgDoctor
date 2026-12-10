# CfgDoctor

Network configuration checker and repair advisor written in MoonBit.

CfgDoctor parses Cisco IOS-style configuration text, statically detects
common configuration mistakes, and reports each problem with its line
number plus a concrete fix suggestion. It is the deterministic
verification layer for LLM/agent-based network configuration repair:
a model proposes a config, CfgDoctor checks it — and `--fix` applies
the repairs that are safe to automate.

## Quick start

Requires the [MoonBit toolchain](https://www.moonbitlang.com/download).

```bash
moon test                                            # run the test suite
moon run cmd/main --target native -- examples/broken.cfg   # diagnose a file
moon run cmd/main --target native -- --json examples/broken.cfg
moon run cmd/main --target native -- --fix examples/broken.cfg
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

Example inputs live in `examples/broken.cfg` and `examples/clean.cfg`.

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
| 1 | Error-severity issues found (with `--fix`: still present after repair) |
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

## Library API

```moonbit
let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
let report = @CfgDoctor.render_text(issues)   // human-readable
let json   = @CfgDoctor.render_json(issues)   // for editors / CI / agents
let fixed  = @CfgDoctor.fix_config(text)      // automatic repairs
let code   = @CfgDoctor.exit_code_for(issues) // 0 or 1, for CI
```

`diagnose_text` and `diagnose_json` combine parse + check + render.

## Project layout

- `types.mbt` — parsed-config data model (keeps source line numbers)
- `text.mbt` — tokenizing / parsing / JSON-escaping helpers
- `ip.mbt` — IPv4 and subnet-mask arithmetic
- `parse.mbt` — IOS-style config parser (hostname / interface / vlan / route / ACL)
- `rules.mbt` — the 13 checks listed above
- `report.mbt` — text/JSON reporters and exit-code mapping
- `fix.mbt` — `--fix` automatic repair rewriting
- `cli.mbt` — command-line argument parsing (unit-tested)
- `cmd/main/` — CLI entry point
- `examples/` — broken and clean sample configurations

## Roadmap

Tracked in [Issues](https://github.com/b772942962-hash/CfgDoctor/issues):
OSPF/BGP basic checks, config diff mode, per-rule switches.

## License

MIT
