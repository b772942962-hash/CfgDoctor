///|
/// Semantic configuration diff: what does a config change *do*, not
/// just which lines moved?
///
/// A text diff cannot answer the questions a reviewer actually has:
/// did this change black-hole a subnet, open a flow the ACL used to
/// block, reroute traffic through a different next hop, or introduce
/// a new error? `diff_configs` answers them by comparing the two
/// parsed configs at four levels:
///
///   1. structure  — interfaces, routes, ACL entries (order matters:
///      first-match), VLANs, OSPF/BGP statements;
///   2. issues     — rule violations introduced vs resolved (matched
///      by rule + message, so pure line movement is not a change);
///   3. routing    — RIB entries added/removed, i.e. what the
///      forwarding plane will actually install;
///   4. flows      — probe flows simulated through both configs with
///      `simulate_reach`; verdict or path changes are reported as
///      gained / lost / path-changed.
///
/// Probes are either explicit (`--flow src>dst[/proto[/dport]]`) or
/// auto-derived: a representative host in every connected subnet
/// talking to a representative host in every routed prefix, as both
/// generic IP and tcp/443, so ACL port rules are exercised too.
///
/// A change is a *regression* when it introduces an error-severity
/// issue or loses a previously reachable flow; that is what the CLI
/// exit code gates on, so `diff` can guard config changes in CI.

///|
/// One probe flow for the reachability comparison.
pub(all) struct FlowSpec {
  from_ip : String
  to_ip : String
  proto : String // "ip" | "tcp" | "udp" | "icmp"
  dport : Int32 // -1 = unspecified
}

///|
/// A probe whose outcome differs between the two configs.
pub(all) struct FlowChange {
  flow : FlowSpec
  kind : String // "lost" | "gained" | "path-changed" | "verdict-changed"
  before_verdict : String
  after_verdict : String
  before_egress : String
  after_egress : String
  before_nexthop : String
  after_nexthop : String
}

///|
/// The full semantic diff between two configs.
pub(all) struct ConfigDiff {
  changes : Array[String] // structural changes, human-readable
  rib_changes : Array[String] // routing-table entries added/removed
  introduced : Array[Issue] // issues present only in the new config
  resolved : Array[Issue] // issues present only in the old config
  flow_changes : Array[FlowChange]
  probes : Int32 // probe flows simulated through both configs
  regressions : Int32 // introduced errors + lost flows
}

///|
/// Parse "src>dst", "src>dst/tcp" or "src>dst/tcp/443".
/// None when malformed.
pub fn parse_flow_spec(spec : String) -> FlowSpec? {
  let halves = split_all(spec, ">")
  if halves.length() != 2 {
    return None
  }
  let from_ip = halves[0].trim().to_owned()
  let tail = split_all(halves[1].trim().to_owned(), "/")
  if tail.length() < 1 || tail.length() > 3 {
    return None
  }
  let to_ip = tail[0].trim().to_owned()
  let mut proto = "ip"
  let mut dport = -1
  if tail.length() >= 2 {
    proto = tail[1].trim().to_owned()
  }
  if tail.length() == 3 {
    dport = parse_uint(tail[2].trim().to_owned())
    if dport < 0 || dport > 65535 {
      return None
    }
  }
  if parse_ipv4(from_ip) < 0L || parse_ipv4(to_ip) < 0L {
    return None
  }
  if proto != "ip" && proto != "tcp" && proto != "udp" && proto != "icmp" {
    return None
  }
  Some({ from_ip, to_ip, proto, dport, })
}

///|
/// "192.168.1.50 -> 198.51.100.10 proto tcp dport 443"
pub fn flow_spec_text(flow : FlowSpec) -> String {
  let mut s = flow.from_ip + " -> " + flow.to_ip + " proto " + flow.proto
  if flow.dport >= 0 {
    s = s + " dport " + flow.dport.to_string()
  }
  s
}

///|
/// Compare two parsed configs. `explicit_flows` empty means
/// auto-derive probes from the connected subnets and routed
/// prefixes of both configs.
pub fn diff_configs(
  old_cfg : Config,
  new_cfg : Config,
  explicit_flows : Array[FlowSpec],
) -> ConfigDiff {
  diff_configs_with(old_cfg, new_cfg, explicit_flows, empty_rule_config())
}

///|
/// As diff_configs, under a per-rule configuration applied to both
/// sides: a disabled rule can neither be introduced nor resolved,
/// and a severity override decides whether an introduced issue
/// counts as a regression. Flow impact is unaffected (forwarding
/// does not depend on rule configuration).
pub fn diff_configs_with(
  old_cfg : Config,
  new_cfg : Config,
  explicit_flows : Array[FlowSpec],
  rule_cfg : RuleConfig,
) -> ConfigDiff {
  let changes = structural_changes(old_cfg, new_cfg)
  let rib_changes = rib_diff(old_cfg, new_cfg)
  let old_issues = apply_rule_config(check_config(old_cfg), rule_cfg)
  let new_issues = apply_rule_config(check_config(new_cfg), rule_cfg)
  let introduced : Array[Issue] = []
  for issue in new_issues {
    if !issue_in(issue, old_issues) {
      introduced.push(issue)
    }
  }
  let resolved : Array[Issue] = []
  for issue in old_issues {
    if !issue_in(issue, new_issues) {
      resolved.push(issue)
    }
  }
  let flows = if explicit_flows.length() > 0 {
    explicit_flows
  } else {
    auto_probes(old_cfg, new_cfg)
  }
  let flow_changes : Array[FlowChange] = []
  let mut lost = 0
  for flow in flows {
    let before = simulate_reach(
      old_cfg,
      flow.from_ip,
      flow.to_ip,
      flow.proto,
      flow.dport,
    )
    let after = simulate_reach(
      new_cfg,
      flow.from_ip,
      flow.to_ip,
      flow.proto,
      flow.dport,
    )
    if before.verdict == after.verdict &&
      before.egress_interface == after.egress_interface &&
      before.nexthop == after.nexthop {
      continue
    }
    let kind = if before.verdict == "reachable" && after.verdict != "reachable" {
      "lost"
    } else if before.verdict != "reachable" && after.verdict == "reachable" {
      "gained"
    } else if before.verdict == after.verdict {
      "path-changed"
    } else {
      "verdict-changed"
    }
    if kind == "lost" {
      lost = lost + 1
    }
    flow_changes.push({
      flow,
      kind,
      before_verdict: before.verdict,
      after_verdict: after.verdict,
      before_egress: before.egress_interface,
      after_egress: after.egress_interface,
      before_nexthop: before.nexthop,
      after_nexthop: after.nexthop,
    })
  }
  let mut introduced_errors = 0
  for issue in introduced {
    if issue.severity == "error" {
      introduced_errors = introduced_errors + 1
    }
  }
  {
    changes,
    rib_changes,
    introduced,
    resolved,
    flow_changes,
    probes: flows.length(),
    regressions: introduced_errors + lost,
  }
}

///|
/// Exit code for a diff: 1 on regression (new error or lost flow),
/// 0 otherwise — benign and improving changes pass the gate.
pub fn diff_exit_code(diff : ConfigDiff) -> Int32 {
  if diff.regressions > 0 {
    1
  } else {
    0
  }
}

// ---------------------------------------------------------------------
// Structural comparison
// ---------------------------------------------------------------------

///|
fn structural_changes(old_cfg : Config, new_cfg : Config) -> Array[String] {
  let out : Array[String] = []
  if old_cfg.hostname != new_cfg.hostname {
    out.push(
      "hostname: " +
      shown(old_cfg.hostname) +
      " -> " +
      shown(new_cfg.hostname) +
      " (cosmetic)",
    )
  }
  // Interfaces, matched by name.
  for iface in new_cfg.interfaces {
    match find_interface(old_cfg, iface.name) {
      None => out.push("interface " + iface.name + " added")
      Some(old) => {
        if old.ip != iface.ip || old.mask != iface.mask {
          out.push(
            "interface " +
            iface.name +
            " address: " +
            addr_text(old) +
            " -> " +
            addr_text(iface),
          )
        }
        if old.shutdown != iface.shutdown {
          out.push(
            "interface " +
            iface.name +
            ": " +
            (if old.shutdown { "shutdown" } else { "no shutdown" }) +
            " -> " +
            (if iface.shutdown { "shutdown" } else { "no shutdown" }),
          )
        }
        if old.acl_in != iface.acl_in {
          out.push(
            "interface " +
            iface.name +
            " inbound ACL: " +
            shown(old.acl_in) +
            " -> " +
            shown(iface.acl_in),
          )
        }
        if old.acl_out != iface.acl_out {
          out.push(
            "interface " +
            iface.name +
            " outbound ACL: " +
            shown(old.acl_out) +
            " -> " +
            shown(iface.acl_out),
          )
        }
        if old.description != iface.description {
          out.push(
            "interface " + iface.name + " description changed (cosmetic)",
          )
        }
      }
    }
  }
  for iface in old_cfg.interfaces {
    match find_interface(new_cfg, iface.name) {
      None => out.push("interface " + iface.name + " removed")
      Some(_) => ()
    }
  }
  set_diff_into(out, "static route", route_texts(old_cfg), route_texts(new_cfg))
  acl_changes_into(out, old_cfg, new_cfg)
  set_diff_into(out, "vlan", vlan_texts(old_cfg), vlan_texts(new_cfg))
  set_diff_into(out, "ospf", ospf_texts(old_cfg), ospf_texts(new_cfg))
  set_diff_into(out, "bgp", bgp_texts(old_cfg), bgp_texts(new_cfg))
  out
}

///|
fn shown(s : String) -> String {
  if s == "" {
    "(none)"
  } else {
    s
  }
}

///|
fn addr_text(iface : InterfaceCfg) -> String {
  if iface.ip == "" {
    "(none)"
  } else {
    iface.ip + " " + iface.mask
  }
}

///|
fn find_interface(cfg : Config, name : String) -> InterfaceCfg? {
  for iface in cfg.interfaces {
    if iface.name == name {
      return Some(iface)
    }
  }
  None
}

///|
fn route_texts(cfg : Config) -> Array[String] {
  let out : Array[String] = []
  for route in cfg.routes {
    push_unique(out, route.network + " " + route.mask + " via " + route.nexthop)
  }
  out
}

///|
fn vlan_texts(cfg : Config) -> Array[String] {
  let out : Array[String] = []
  for vlan in cfg.vlans {
    push_unique(out, vlan.id.to_string())
  }
  out
}

///|
fn ospf_texts(cfg : Config) -> Array[String] {
  let out : Array[String] = []
  for proc in cfg.ospf {
    push_unique(
      out,
      "process " +
      proc.process_id.to_string() +
      " router-id " +
      shown(proc.router_id),
    )
    for net in proc.networks {
      push_unique(
        out,
        "process " +
        proc.process_id.to_string() +
        " network " +
        net.network +
        " " +
        net.wildcard +
        " area " +
        net.area,
      )
    }
  }
  out
}

///|
fn bgp_texts(cfg : Config) -> Array[String] {
  let out : Array[String] = []
  for proc in cfg.bgp {
    push_unique(out, "local AS " + proc.local_as.to_string())
    for neighbor in proc.neighbors {
      push_unique(
        out,
        "neighbor " +
        neighbor.ip +
        " remote-as " +
        neighbor.remote_as.to_string(),
      )
    }
    for network in proc.networks {
      push_unique(out, "network " + network)
    }
  }
  out
}

///|
/// ACLs are ordered lists (first match wins), so entry additions and
/// removals are reported per ACL, and a pure reorder of the same
/// entries is flagged separately — it can flip permit/deny outcomes
/// without any line being added or removed.
fn acl_changes_into(
  out : Array[String],
  old_cfg : Config,
  new_cfg : Config,
) -> Unit {
  let names : Array[String] = []
  for entry in old_cfg.acl_entries {
    push_unique(names, entry.acl)
  }
  for entry in new_cfg.acl_entries {
    push_unique(names, entry.acl)
  }
  for name in names {
    let old_entries = acl_entry_texts(old_cfg, name)
    let new_entries = acl_entry_texts(new_cfg, name)
    for entry in new_entries {
      if !old_entries.contains(entry) {
        out.push("ACL " + name + " entry added: " + entry)
      }
    }
    for entry in old_entries {
      if !new_entries.contains(entry) {
        out.push("ACL " + name + " entry removed: " + entry)
      }
    }
    if old_entries.length() == new_entries.length() && old_entries.length() > 1 {
      let mut same_set = true
      let mut same_order = true
      for i = 0; i < old_entries.length(); i = i + 1 {
        if !new_entries.contains(old_entries[i]) {
          same_set = false
        }
        if old_entries[i] != new_entries[i] {
          same_order = false
        }
      }
      if same_set && !same_order {
        out.push(
          "ACL " +
          name +
          " entry order changed (first-match semantics may flip outcomes)",
        )
      }
    }
  }
}

///|
fn acl_entry_texts(cfg : Config, name : String) -> Array[String] {
  let out : Array[String] = []
  for entry in cfg.acl_entries {
    if entry.acl == name {
      out.push(entry.action + " " + entry.rest)
    }
  }
  out
}

///|
fn set_diff_into(
  out : Array[String],
  label : String,
  old_items : Array[String],
  new_items : Array[String],
) -> Unit {
  for item in new_items {
    if !old_items.contains(item) {
      out.push(label + " added: " + item)
    }
  }
  for item in old_items {
    if !new_items.contains(item) {
      out.push(label + " removed: " + item)
    }
  }
}

// ---------------------------------------------------------------------
// Routing-table and issue comparison
// ---------------------------------------------------------------------

///|
fn rib_diff(old_cfg : Config, new_cfg : Config) -> Array[String] {
  let old_rib : Array[String] = []
  for entry in build_routing_table(old_cfg) {
    push_unique(old_rib, describe_route(entry))
  }
  let new_rib : Array[String] = []
  for entry in build_routing_table(new_cfg) {
    push_unique(new_rib, describe_route(entry))
  }
  let out : Array[String] = []
  for entry in new_rib {
    if !old_rib.contains(entry) {
      out.push("route installed: " + entry)
    }
  }
  for entry in old_rib {
    if !new_rib.contains(entry) {
      out.push("route withdrawn: " + entry)
    }
  }
  out
}

///|
/// Issues match on rule + message; line numbers are excluded so
/// inserting a comment above a problem does not "introduce" it.
fn issue_in(issue : Issue, issues : Array[Issue]) -> Bool {
  for other in issues {
    if other.rule == issue.rule && other.message == issue.message {
      return true
    }
  }
  false
}

// ---------------------------------------------------------------------
// Auto-derived probes
// ---------------------------------------------------------------------

///|
/// Representative source hosts (one per connected subnet in either
/// config) × representative destinations (one per routed prefix in
/// either config), each as ip and tcp/443. Capped so a huge config
/// cannot turn diff into a quadratic simulation; explicit --flow
/// probes are never capped.
fn auto_probes(old_cfg : Config, new_cfg : Config) -> Array[FlowSpec] {
  // Sources: representative hosts of host subnets (prefix <= 24).
  // Point-to-point /30 WAN links would otherwise generate nonsense
  // probes "from the ISP gateway"; they are only used when a config
  // has no host subnet at all.
  let sources : Array[String] = []
  let fallback_sources : Array[String] = []
  for cfg in [old_cfg, new_cfg] {
    for iface in cfg.interfaces {
      if iface.ip == "" || iface.shutdown {
        continue
      }
      let ip = parse_ipv4(iface.ip)
      let mask = parse_ipv4(iface.mask)
      if ip < 0L || !is_valid_mask(mask) {
        continue
      }
      let host = format_ipv4(representative_host(ip & mask, mask))
      push_unique(fallback_sources, host)
      if prefix_len(mask) <= 24 {
        push_unique(sources, host)
      }
    }
  }
  let probe_sources = if sources.length() > 0 { sources } else { fallback_sources }
  // Destinations: every static prefix (incl. the default route,
  // represented by a documentation address) plus host subnets.
  let destinations : Array[String] = []
  let fallback_destinations : Array[String] = []
  for cfg in [old_cfg, new_cfg] {
    for entry in build_routing_table(cfg) {
      let host = format_ipv4(representative_host(entry.network, entry.mask))
      push_unique(fallback_destinations, host)
      if entry.kind == "static" || entry.prefix <= 24 {
        push_unique(destinations, host)
      }
    }
  }
  let probe_destinations = if destinations.length() > 0 {
    destinations
  } else {
    fallback_destinations
  }
  let flows : Array[FlowSpec] = []
  for src in probe_sources {
    for dst in probe_destinations {
      if src == dst || flows.length() >= 128 {
        continue
      }
      flows.push({ from_ip: src, to_ip: dst, proto: "ip", dport: -1 })
      if flows.length() < 128 {
        flows.push({ from_ip: src, to_ip: dst, proto: "tcp", dport: 443 })
      }
    }
  }
  flows
}

///|
/// A host address inside network/mask that is neither the network
/// nor (for small subnets) the broadcast address. The default route
/// 0.0.0.0/0 is represented by a TEST-NET-3 address
/// (203.0.113.0/24 is documentation space; 198.51.100.10 likewise),
/// so "did we lose the internet?" shows up as a probe.
fn representative_host(network : Int64, mask : Int64) -> Int64 {
  let prefix = prefix_len(mask)
  if prefix == 0 {
    return parse_ipv4("198.51.100.10")
  }
  if prefix >= 31 {
    return network
  }
  // Host-space size is 2^(32-prefix); pick an offset safely inside.
  let mut size : Int64 = 1L
  for i = 0; i < 32 - prefix; i = i + 1 {
    size = size * 2L
  }
  let offset : Int64 = if size > 100L {
    50L
  } else if size > 4L {
    2L
  } else {
    1L
  }
  network + offset
}

// ---------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------

///|
/// Human-readable semantic diff for change review.
pub fn render_diff_text(
  diff : ConfigDiff,
  old_name : String,
  new_name : String,
) -> String {
  let mut out = "CfgDoctor semantic diff: " +
    old_name +
    " -> " +
    new_name +
    "\n"
  out = out +
    "\nStructural changes (" +
    diff.changes.length().to_string() +
    "):\n"
  out = out + bullet_list(diff.changes, "no structural changes")
  out = out +
    "\nRouting table (" +
    diff.rib_changes.length().to_string() +
    "):\n"
  out = out + bullet_list(diff.rib_changes, "routing table unchanged")
  out = out +
    "\nIssues introduced (" +
    diff.introduced.length().to_string() +
    "):\n"
  out = out + issue_list(diff.introduced)
  out = out +
    "\nIssues resolved (" +
    diff.resolved.length().to_string() +
    "):\n"
  out = out + issue_list(diff.resolved)
  out = out +
    "\nFlow impact (" +
    diff.flow_changes.length().to_string() +
    " changed of " +
    diff.probes.to_string() +
    " probes):\n"
  if diff.flow_changes.length() == 0 {
    out = out + "  no probe flow changed verdict or path\n"
  }
  for change in diff.flow_changes {
    out = out +
      "  [" +
      change.kind +
      "] " +
      flow_spec_text(change.flow) +
      ": " +
      change.before_verdict +
      " -> " +
      change.after_verdict +
      path_text(change) +
      "\n"
  }
  out = out +
    "\nVerdict: " +
    (if diff.regressions > 0 {
      "REGRESSION (" +
      diff.regressions.to_string() +
      " introduced error(s)/lost flow(s))"
    } else {
      "no regression"
    }) +
    "\n"
  out
}

///|
fn path_text(change : FlowChange) -> String {
  if change.before_egress == change.after_egress &&
    change.before_nexthop == change.after_nexthop {
    ""
  } else {
    " (via " +
    shown(change.before_egress) +
    "/" +
    shown(change.before_nexthop) +
    " -> " +
    shown(change.after_egress) +
    "/" +
    shown(change.after_nexthop) +
    ")"
  }
}

///|
fn bullet_list(items : Array[String], empty_text : String) -> String {
  if items.length() == 0 {
    return "  " + empty_text + "\n"
  }
  let mut out = ""
  for item in items {
    out = out + "  - " + item + "\n"
  }
  out
}

///|
fn issue_list(issues : Array[Issue]) -> String {
  if issues.length() == 0 {
    return "  none\n"
  }
  let mut out = ""
  for issue in issues {
    out = out +
      "  - [" +
      issue.severity +
      "] " +
      issue.rule +
      " (line " +
      issue.line.to_string() +
      "): " +
      issue.message +
      "\n"
  }
  out
}

///|
/// Machine-readable diff (`cfgdoctor.diff/v1`) for CI gates and
/// agent repair loops: an agent can diff its proposed fix against
/// the original and check `summary.regressions == 0` before
/// presenting it.
pub fn render_diff_json(
  diff : ConfigDiff,
  old_name : String,
  new_name : String,
) -> String {
  let mut out = "{\n"
  out = out + "  \"schema\": \"cfgdoctor.diff/v1\",\n"
  out = out + "  \"old\": \"" + json_escape(old_name) + "\",\n"
  out = out + "  \"new\": \"" + json_escape(new_name) + "\",\n"
  out = out +
    "  \"summary\": {\"changes\": " +
    diff.changes.length().to_string() +
    ", \"rib_changes\": " +
    diff.rib_changes.length().to_string() +
    ", \"introduced\": " +
    diff.introduced.length().to_string() +
    ", \"resolved\": " +
    diff.resolved.length().to_string() +
    ", \"probes\": " +
    diff.probes.to_string() +
    ", \"flow_changes\": " +
    diff.flow_changes.length().to_string() +
    ", \"regressions\": " +
    diff.regressions.to_string() +
    "},\n"
  out = out + "  \"changes\": " + string_array_json(diff.changes) + ",\n"
  out = out +
    "  \"rib_changes\": " +
    string_array_json(diff.rib_changes) +
    ",\n"
  out = out + "  \"introduced\": " + issues_json(diff.introduced) + ",\n"
  out = out + "  \"resolved\": " + issues_json(diff.resolved) + ",\n"
  out = out + "  \"flow_changes\": ["
  let mut first = true
  for change in diff.flow_changes {
    if !first {
      out = out + ","
    }
    first = false
    out = out +
      "\n    {\"kind\": \"" +
      change.kind +
      "\", \"flow\": \"" +
      json_escape(flow_spec_text(change.flow)) +
      "\", \"before\": \"" +
      change.before_verdict +
      "\", \"after\": \"" +
      change.after_verdict +
      "\", \"before_egress\": \"" +
      json_escape(change.before_egress) +
      "\", \"after_egress\": \"" +
      json_escape(change.after_egress) +
      "\", \"before_nexthop\": \"" +
      json_escape(change.before_nexthop) +
      "\", \"after_nexthop\": \"" +
      json_escape(change.after_nexthop) +
      "\"}"
  }
  if diff.flow_changes.length() > 0 {
    out = out + "\n  "
  }
  out + "]\n}\n"
}

///|
fn string_array_json(items : Array[String]) -> String {
  let mut out = "["
  let mut first = true
  for item in items {
    if !first {
      out = out + ", "
    }
    first = false
    out = out + "\"" + json_escape(item) + "\""
  }
  out + "]"
}

///|
fn issues_json(issues : Array[Issue]) -> String {
  let mut out = "["
  let mut first = true
  for issue in issues {
    if !first {
      out = out + ","
    }
    first = false
    out = out +
      "\n    {\"rule\": \"" +
      json_escape(issue.rule) +
      "\", \"severity\": \"" +
      json_escape(issue.severity) +
      "\", \"line\": " +
      issue.line.to_string() +
      ", \"message\": \"" +
      json_escape(issue.message) +
      "\"}"
  }
  if issues.length() > 0 {
    out = out + "\n  "
  }
  out + "]"
}

// ---------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------

///|
fn split_all(s : String, sep : String) -> Array[String] {
  let out : Array[String] = []
  for part in s.split(sep) {
    out.push(part.to_owned())
  }
  out
}

///|
fn push_unique(items : Array[String], item : String) -> Unit {
  if !items.contains(item) {
    items.push(item)
  }
}
