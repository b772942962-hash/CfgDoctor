///|
/// Command-line argument parsing, kept in the library so it is unit
/// testable without spawning the binary.

///|
pub struct CliOptions {
  paths : Array[String] // config files/directories, [] = built-in sample
  json : Bool
  fix : Bool
  clean : Bool // diagnose the built-in clean sample instead
  help : Bool
  error : String // non-empty when the arguments are invalid
  command : String // "" = diagnose, "reach"/"path"/"diff"/"topology"/"topodiff"/"resilience"
  from_ip : String // reach: source address
  to_ip : String // reach: destination address
  proto : String // reach: ip | tcp | udp | icmp
  dport : Int // reach: destination port, -1 = unspecified
  agent : Bool // structured diagnosis for LLM/agent repair loops
  flows : Array[String] // diff: explicit probe flows, src>dst[/proto[/dport]]
  disable_specs : Array[String] // raw --disable values (ruleconfig.mbt)
  only_specs : Array[String] // raw --only values
  severity_specs : Array[String] // raw --severity rule=level values
  return_path : Bool // path: also verify the reverse (reply) flow
  sweep_devices : Bool // resilience: also sweep single-device failures
}

///|
pub fn usage_text() -> String {
  "CfgDoctor - network configuration checker and repair advisor\n" +
  "\n" +
  "Usage:\n" +
  "  cfgdoctor [options] [config-file-or-dir ...]\n" +
  "  cfgdoctor reach <config-file> --from <ip> --to <ip> [options]\n" +
  "  cfgdoctor path <config-file>... --from <ip> --to <ip> [options]\n" +
  "  cfgdoctor diff <old-file> <new-file> [options]\n" +
  "  cfgdoctor topology <config-file> <config-file>... [options]\n" +
  "  cfgdoctor topodiff <before-dir> <after-dir> [options]\n" +
  "  cfgdoctor resilience <config-file> <config-file>... [options]\n" +
  "\n" +
  "Arguments:\n" +
  "  config-file-or-dir   IOS-style config file(s) to diagnose;\n" +
  "                       directories are scanned for *.cfg/*.conf/*.txt\n" +
  "                       (omit to diagnose the built-in broken sample)\n" +
  "\n" +
  "Options:\n" +
  "  --json        print the report as JSON (for editors / CI / agents)\n" +
  "  --agent       print structured diagnosis JSON for LLM/agent\n" +
  "                repair loops (issues, fixes, verify command)\n" +
  "  --fix         print the config with automatic repairs applied\n" +
  "                (single file only)\n" +
  "  --clean       diagnose the built-in clean sample\n" +
  "  --disable <rules>   disable rules (comma list, repeatable)\n" +
  "  --only <rules>      run only these rules (comma list,\n" +
  "                      repeatable)\n" +
  "  --severity <rule>=<error|warning|off>\n" +
  "                      override a rule's severity (repeatable);\n" +
  "                      unknown rule names are a usage error\n" +
  "  -h, --help    show this help\n" +
  "\n" +
  "Reachability simulation:\n" +
  "  reach <config-file> --from <ip> --to <ip>\n" +
  "                      simulate forwarding of one flow through the\n" +
  "                      device: ingress ACL, longest-prefix route\n" +
  "                      lookup with next-hop recursion, egress ACL.\n" +
  "                      Verdict: reachable / blocked-by-acl / no-route\n" +
  "                      (exit 0 when reachable, 1 otherwise)\n" +
  "  --proto <p>         flow protocol: ip (default), tcp, udp, icmp\n" +
  "  --dport <n>         flow destination port (tcp/udp)\n" +
  "\n" +
  "Multi-device path simulation:\n" +
  "  path <config-file>... --from <ip> --to <ip>\n" +
  "                      simulate forwarding across every supplied\n" +
  "                      device: each next hop hands off to the\n" +
  "                      device owning that address, entering on\n" +
  "                      that interface so transit inbound ACLs\n" +
  "                      apply. Verdict: delivered / blocked-by-acl /\n" +
  "                      no-route / loop / no-ingress /\n" +
  "                      ambiguous-start / unknown-nexthop /\n" +
  "                      ambiguous-nexthop (exit 0 only when\n" +
  "                      delivered). --proto/--dport/--json as reach.\n" +
  "  --return            with path: also simulate the reply flow\n" +
  "                      (to -> from, ephemeral destination port)\n" +
  "                      and report one-way connectivity\n" +
  "                      (return-<verdict>) and asymmetric paths;\n" +
  "                      exit 0 only when both directions deliver\n" +
  "\n" +
  "Semantic diff:\n" +
  "  diff <old> <new>    compare two configs by effect, not lines:\n" +
  "                      structural changes, routing-table delta,\n" +
  "                      issues introduced/resolved, and probe flows\n" +
  "                      gained/lost/rerouted (auto-derived unless\n" +
  "                      --flow is given). Exit 1 on regression:\n" +
  "                      a new error issue or a lost flow.\n" +
  "  --flow <spec>       probe flow src>dst[/proto[/dport]],\n" +
  "                      repeatable, e.g. --flow 192.168.1.50>8.8.8.8/tcp/443\n" +
  "\n" +
  "Cross-device topology consistency:\n" +
  "  topology <cfg> <cfg>...\n" +
  "                      compare the supplied devices against each\n" +
  "                      other: duplicate hostname/address/OSPF\n" +
  "                      router-id, subnet-mask and OSPF-area\n" +
  "                      agreement on shared links, BGP remote-as\n" +
  "                      and reciprocal-neighbour symmetry. Exit 1\n" +
  "                      on any error-severity finding. Rule options\n" +
  "                      (--disable/--only/--severity) and --json\n" +
  "                      apply as in diagnosis.\n" +
  "\n" +
  "Topology diff:\n" +
  "  topodiff <before> <after>\n" +
  "                      compare two topology snapshots (each a\n" +
  "                      directory of config files, or one file):\n" +
  "                      devices added/removed (matched by\n" +
  "                      hostname), per-device structural and\n" +
  "                      full-table routing changes including\n" +
  "                      learned OSPF/BGP routes, single- and\n" +
  "                      cross-device issues introduced/resolved,\n" +
  "                      and LAN-to-LAN probe flows gained/lost/\n" +
  "                      rerouted across the whole topology.\n" +
  "                      Exit 1 on regression: a new error issue\n" +
  "                      or a lost flow. --flow, --json and rule\n" +
  "                      options apply as in diff.\n" +
  "\n" +
  "Single-link failure resilience:\n" +
  "  resilience <cfg> <cfg>...\n" +
  "                      sweep every shared link: shut both ends,\n" +
  "                      rebuild routing (incl. learned OSPF/BGP\n" +
  "                      routes) and re-simulate every probe flow\n" +
  "                      the intact topology delivers. A link whose\n" +
  "                      failure loses a delivered flow is CRITICAL\n" +
  "                      (single point of failure); flows surviving\n" +
  "                      over a different chain are rerouted. Exit 1\n" +
  "                      when any link is critical. --flow/--json\n" +
  "                      apply; rule options do not (forwarding\n" +
  "                      simulation, like path).\n" +
  "  --devices           with resilience: also remove each device\n" +
  "                      in turn. Losses of LANs attached only to\n" +
  "                      the dead device are reported separately\n" +
  "                      (attached-lost); a device is CRITICAL\n" +
  "                      only when transit traffic between other\n" +
  "                      devices' LANs dies with it.\n"
}

///|
pub fn parse_args(args : Array[String]) -> CliOptions {
  let paths : Array[String] = []
  let mut json = false
  let mut fix = false
  let mut clean = false
  let mut help = false
  let mut error = ""
  let mut command = ""
  let mut from_ip = ""
  let mut to_ip = ""
  let mut proto = "ip"
  let mut dport = -1
  let mut agent = false
  let flows : Array[String] = []
  let disable_specs : Array[String] = []
  let only_specs : Array[String] = []
  let severity_specs : Array[String] = []
  let mut return_path = false
  let mut sweep_devices = false
  let mut i = 0
  while i < args.length() {
    let arg = args[i]
    if i == 0 && (arg == "reach" || arg == "path" || arg == "diff" ||
      arg == "topology" || arg == "topodiff" || arg == "resilience") {
      command = arg
    } else if arg == "--json" {
      json = true
    } else if arg == "--agent" {
      agent = true
    } else if arg == "--fix" {
      fix = true
    } else if arg == "--clean" {
      clean = true
    } else if arg == "--return" {
      return_path = true
    } else if arg == "--devices" {
      sweep_devices = true
    } else if arg == "-h" || arg == "--help" {
      help = true
    } else if arg == "--disable" || arg == "--only" ||
      arg == "--severity" {
      if i + 1 >= args.length() {
        error = arg + " needs a value"
      } else {
        let value = args[i + 1]
        i = i + 1
        if arg == "--disable" {
          disable_specs.push(value)
        } else if arg == "--only" {
          only_specs.push(value)
        } else {
          severity_specs.push(value)
        }
      }
    } else if arg.has_prefix("--disable=") {
      disable_specs.push(arg[10:].to_owned())
    } else if arg.has_prefix("--only=") {
      only_specs.push(arg[7:].to_owned())
    } else if arg.has_prefix("--severity=") {
      severity_specs.push(arg[11:].to_owned())
    } else if arg == "--flow" {
      if i + 1 >= args.length() {
        error = "--flow needs a value"
      } else {
        flows.push(args[i + 1])
        i = i + 1
      }
    } else if arg == "--from" || arg == "--to" || arg == "--proto" ||
      arg == "--dport" {
      if i + 1 >= args.length() {
        error = arg + " needs a value"
      } else {
        let value = args[i + 1]
        i = i + 1
        if arg == "--from" {
          from_ip = value
        } else if arg == "--to" {
          to_ip = value
        } else if arg == "--proto" {
          proto = value
        } else {
          dport = parse_uint(value)
          if dport < 0 || dport > 65535 {
            error = "--dport must be 0-65535"
          }
        }
      }
    } else if arg.has_prefix("-") {
      error = "unknown option: " + arg
    } else {
      paths.push(arg)
    }
    i = i + 1
  }
  if paths.length() > 0 && clean {
    error = "--clean cannot be combined with config files"
  }
  if fix && paths.length() > 1 {
    error = "--fix works on a single config file"
  }
  if agent && paths.length() > 1 {
    error = "--agent works on a single config file"
  }
  if agent && fix {
    error = "--agent and --fix cannot be combined"
  }
  if command == "resilience" {
    if paths.length() < 2 {
      error = "resilience needs at least two config files to sweep"
    } else if fix || clean || agent {
      error = "resilience cannot be combined with --fix/--clean/--agent"
    } else if from_ip != "" || to_ip != "" {
      error = "resilience probes use --flow, not --from/--to"
    } else {
      for spec in flows {
        match parse_flow_spec(spec) {
          None => error = "invalid --flow spec: " + spec
          Some(_) => ()
        }
      }
    }
  }
  if command == "diff" || command == "topodiff" {
    if paths.length() != 2 {
      error = if command == "diff" {
        "diff needs exactly two config files: <old> <new>"
      } else {
        "topodiff needs exactly two snapshots: <before-dir> <after-dir>"
      }
    } else if fix || clean || agent {
      error = command + " cannot be combined with --fix/--clean/--agent"
    } else if from_ip != "" || to_ip != "" {
      error = command + " probes use --flow, not --from/--to"
    } else {
      for spec in flows {
        match parse_flow_spec(spec) {
          None => error = "invalid --flow spec: " + spec
          Some(_) => ()
        }
      }
    }
  } else if flows.length() > 0 && command != "resilience" {
    error = "--flow only works with the diff/topodiff/resilience commands"
  }
  if command == "topology" {
    if paths.length() < 2 {
      error = "topology needs at least two config files to compare"
    } else if fix || clean || agent {
      error = "topology cannot be combined with --fix/--clean/--agent"
    } else if from_ip != "" || to_ip != "" {
      error = "topology compares whole configs, not --from/--to flows"
    }
  }
  if return_path && command != "path" {
    error = "--return only works with the path command"
  }
  if sweep_devices && command != "resilience" {
    error = "--devices only works with the resilience command"
  }
  if command == "reach" || command == "path" {
    if command == "reach" && paths.length() != 1 {
      error = "reach needs exactly one config file"
    } else if command == "path" && paths.length() == 0 {
      error = "path needs at least one config file (usually several)"
    } else if from_ip == "" || to_ip == "" {
      error = command + " needs --from <ip> and --to <ip>"
    } else if parse_ipv4(from_ip) < 0L || parse_ipv4(to_ip) < 0L {
      error = command + " --from/--to must be valid IPv4 addresses"
    } else if proto != "ip" && proto != "tcp" && proto != "udp" &&
      proto != "icmp" {
      error = "--proto must be ip, tcp, udp or icmp"
    } else if fix || clean || agent {
      error = command + " cannot be combined with --fix/--clean/--agent"
    }
  } else if command != "topology" && command != "diff" &&
    command != "topodiff" && command != "resilience" &&
    (from_ip != "" || to_ip != "") {
    error = "--from/--to only work with the reach/path commands"
  }
  // Rule configuration is validated here so a typo'd rule name
  // fails as a usage error instead of silently weakening a gate.
  // reach/path simulate forwarding, not rules, so rule options
  // there would be a silent no-op: reject them.
  if error == "" {
    let (_, rule_error) = parse_rule_config(
      disable_specs,
      only_specs,
      severity_specs,
    )
    if rule_error != "" {
      error = rule_error
    } else if (command == "reach" || command == "path" ||
        command == "resilience") &&
      (disable_specs.length() > 0 || only_specs.length() > 0 ||
        severity_specs.length() > 0) {
      error = "--disable/--only/--severity do not apply to " + command
    }
  }
  {
    paths,
    json,
    fix,
    clean,
    help,
    error,
    command,
    from_ip,
    to_ip,
    proto,
    dport,
    agent,
    flows,
    disable_specs,
    only_specs,
    severity_specs,
    return_path,
    sweep_devices,
  }
}

///|
/// Whether a directory entry looks like a config file worth checking.
pub fn is_config_filename(name : String) -> Bool {
  name.has_suffix(".cfg") || name.has_suffix(".conf") ||
  name.has_suffix(".txt")
}
