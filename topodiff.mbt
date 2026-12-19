///|
/// Topology-level semantic diff: what does a multi-device change
/// *do* to the whole network, not just to each config in isolation?
///
/// Single-device `diff` cannot see the failures that only exist
/// between devices: an OSPF area change on R3 is a one-line edit
/// that diagnoses clean on R3 and diffs benign on R3, yet it drops
/// the R2-R3 adjacency and black-holes every LAN behind R3. This
/// module compares two snapshots of a topology (each a set of
/// device configs, matched by name) at four levels:
///
///   1. devices    — added / removed devices, and per-device
///      structural changes for devices present in both snapshots;
///   2. routing    — full-table delta per device, including the
///      OSPF/BGP routes learned from peers (`dynamic.mbt`), so a
///      withdrawn learned route is visible on devices whose own
///      config never changed;
///   3. issues     — single-device and cross-device (`topology`)
///      findings introduced vs resolved, matched by
///      device + rule + message;
///   4. flows      — probe flows between host subnets simulated
///      across the whole topology with `simulate_path` on both
///      snapshots; delivered->not is `lost`, not->delivered is
///      `gained`, delivered both ways over a different device
///      chain is `path-changed`.
///
/// A change is a *regression* when it introduces an error-severity
/// issue or loses a previously delivered flow — the same gate as
/// `diff`, lifted to the topology, so a change window touching
/// several devices can be guarded in CI from two config snapshots.

///|
/// A probe whose end-to-end outcome differs between snapshots.
pub(all) struct TopoFlowChange {
  flow : FlowSpec
  kind : String // "lost" | "gained" | "path-changed" | "verdict-changed"
  before_verdict : String
  after_verdict : String
  before_chain : String // "R1 -> R2 -> R3", "" when none visited
  after_chain : String
}

///|
/// The full semantic diff between two topology snapshots.
pub(all) struct TopologyDiff {
  devices_added : Array[String]
  devices_removed : Array[String]
  changes : Array[String] // per-device structural, "R2: ..." prefixed
  rib_changes : Array[String] // full-table delta, "R1: route ..."
  introduced : Array[TopologyIssue]
  resolved : Array[TopologyIssue]
  flow_changes : Array[TopoFlowChange]
  probes : Int32 // probe flows simulated on both snapshots
  regressions : Int32 // introduced errors + lost flows
}

///|
/// Compare two topology snapshots. Devices match by name (hostname
/// in the CLI); a name present in only one snapshot is an
/// added/removed device. `explicit_flows` empty means auto-derive
/// LAN-to-LAN probes from the host subnets of both snapshots.
pub fn diff_topologies(
  before : Array[DeviceCfg],
  after : Array[DeviceCfg],
  explicit_flows : Array[FlowSpec],
) -> TopologyDiff {
  diff_topologies_with(before, after, explicit_flows, empty_rule_config())
}

///|
/// As diff_topologies, under a per-rule configuration applied to
/// both snapshots (single-device and cross-device findings alike),
/// so a disabled rule can neither be introduced nor resolved and a
/// severity override decides what counts as a regression.
pub fn diff_topologies_with(
  before : Array[DeviceCfg],
  after : Array[DeviceCfg],
  explicit_flows : Array[FlowSpec],
  rule_cfg : RuleConfig,
) -> TopologyDiff {
  // Match devices by name; each after-device matches at most one
  // before-device, so a duplicated hostname surfaces as an
  // added/removed device instead of silently pairing twice.
  let matched_before : Array[Int] = [] // parallel to `after`, -1 = added
  let used_before : Array[Bool] = []
  for _ in before {
    used_before.push(false)
  }
  let devices_added : Array[String] = []
  for device in after {
    let mut found = -1
    for i = 0; i < before.length(); i = i + 1 {
      if !used_before[i] && before[i].name == device.name {
        found = i
        break
      }
    }
    if found >= 0 {
      used_before[found] = true
    } else {
      devices_added.push(device.name)
    }
    matched_before.push(found)
  }
  let devices_removed : Array[String] = []
  for i = 0; i < before.length(); i = i + 1 {
    if !used_before[i] {
      devices_removed.push(before[i].name)
    }
  }
  // Structural changes per matched device.
  let changes : Array[String] = []
  for j = 0; j < after.length(); j = j + 1 {
    let i = matched_before[j]
    if i >= 0 {
      for change in structural_changes(before[i].cfg, after[j].cfg) {
        changes.push(after[j].name + ": " + change)
      }
    }
  }
  // Full-table RIB delta per matched device. Tables include
  // learned OSPF/BGP routes, so a peer's change shows up here on
  // devices whose own config is untouched.
  let before_tables = build_device_tables(before)
  let after_tables = build_device_tables(after)
  let rib_changes : Array[String] = []
  for j = 0; j < after.length(); j = j + 1 {
    let i = matched_before[j]
    if i < 0 {
      continue
    }
    let old_rib = effective_rib(before_tables[i])
    let new_rib = effective_rib(after_tables[j])
    for entry in new_rib {
      if !old_rib.contains(entry) {
        rib_changes.push(after[j].name + ": route installed: " + entry)
      }
    }
    for entry in old_rib {
      if !new_rib.contains(entry) {
        rib_changes.push(after[j].name + ": route withdrawn: " + entry)
      }
    }
  }
  // Issues: single-device findings per device plus cross-device
  // topology findings, on both snapshots.
  let before_issues = snapshot_issues(before, rule_cfg)
  let after_issues = snapshot_issues(after, rule_cfg)
  let introduced : Array[TopologyIssue] = []
  for finding in after_issues {
    if !topo_issue_in(finding, before_issues) {
      introduced.push(finding)
    }
  }
  let resolved : Array[TopologyIssue] = []
  for finding in before_issues {
    if !topo_issue_in(finding, after_issues) {
      resolved.push(finding)
    }
  }
  // Probe flows across the whole topology on both snapshots.
  let flows = if explicit_flows.length() > 0 {
    explicit_flows
  } else {
    auto_topo_probes(before, after)
  }
  let flow_changes : Array[TopoFlowChange] = []
  let mut lost = 0
  for flow in flows {
    let b = simulate_path(
      before, flow.from_ip, flow.to_ip, flow.proto, flow.dport,
    )
    let a = simulate_path(
      after, flow.from_ip, flow.to_ip, flow.proto, flow.dport,
    )
    let before_chain = chain_text(b.devices)
    let after_chain = chain_text(a.devices)
    if b.verdict == a.verdict && before_chain == after_chain {
      continue
    }
    let kind = if b.verdict == "delivered" && a.verdict != "delivered" {
      "lost"
    } else if b.verdict != "delivered" && a.verdict == "delivered" {
      "gained"
    } else if b.verdict == a.verdict {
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
      before_verdict: b.verdict,
      after_verdict: a.verdict,
      before_chain,
      after_chain,
    })
  }
  let mut introduced_errors = 0
  for finding in introduced {
    if finding.issue.severity == "error" {
      introduced_errors = introduced_errors + 1
    }
  }
  {
    devices_added,
    devices_removed,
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
/// Exit code for a topology diff: 1 on regression (new error or
/// lost flow), 0 otherwise.
pub fn topodiff_exit_code(diff : TopologyDiff) -> Int32 {
  if diff.regressions > 0 {
    1
  } else {
    0
  }
}

///|
/// The routes a device would actually install: the best entry per
/// prefix under IOS selection (longest prefix is per-destination,
/// so per exact prefix: administrative distance, then metric).
/// Shadowed entries — an OSPF route to a directly connected subnet,
/// a static route covering a learned one — never forward traffic,
/// so their appearance/disappearance is not a routing change.
fn effective_rib(table : Array[RouteEntry]) -> Array[String] {
  let best : Array[RouteEntry] = []
  for entry in table {
    let mut replaced = false
    for k = 0; k < best.length(); k = k + 1 {
      if best[k].network == entry.network && best[k].prefix == entry.prefix {
        if route_better(entry, best[k]) {
          best[k] = entry
        }
        replaced = true
        break
      }
    }
    if !replaced {
      best.push(entry)
    }
  }
  let out : Array[String] = []
  for entry in best {
    push_unique(out, describe_route(entry))
  }
  out
}

///|
/// Every finding one snapshot produces: per-device rule issues
/// (attributed to their device) plus cross-device topology
/// findings, under the rule configuration.
fn snapshot_issues(
  devices : Array[DeviceCfg],
  rule_cfg : RuleConfig,
) -> Array[TopologyIssue] {
  let out : Array[TopologyIssue] = []
  for device in devices {
    for issue in apply_rule_config(check_config(device.cfg), rule_cfg) {
      out.push({ device: device.name, issue })
    }
  }
  for finding in check_topology_with(devices, rule_cfg) {
    out.push(finding)
  }
  out
}

///|
/// Findings match on device + rule + message; line numbers are
/// excluded so inserting a comment above a problem does not
/// "introduce" it.
fn topo_issue_in(
  finding : TopologyIssue,
  findings : Array[TopologyIssue],
) -> Bool {
  for other in findings {
    if other.device == finding.device &&
      other.issue.rule == finding.issue.rule &&
      other.issue.message == finding.issue.message {
      return true
    }
  }
  false
}

///|
/// Auto-derived probes: a representative host in every host subnet
/// (prefix <= /24, so point-to-point WAN links do not generate
/// "from the link itself" noise) of either snapshot, talking to a
/// representative host in every other host subnet, as generic IP
/// and tcp/443. Falls back to all subnets when no host subnet
/// exists. Capped so a large topology cannot turn the diff into a
/// quadratic simulation; explicit --flow probes are never capped.
fn auto_topo_probes(
  before : Array[DeviceCfg],
  after : Array[DeviceCfg],
) -> Array[FlowSpec] {
  let hosts : Array[String] = []
  let fallback : Array[String] = []
  for devices in [before, after] {
    for device in devices {
      for iface in device.cfg.interfaces {
        if iface.ip == "" || iface.shutdown {
          continue
        }
        let ip = parse_ipv4(iface.ip)
        let mask = parse_ipv4(iface.mask)
        if ip < 0L || !is_valid_mask(mask) {
          continue
        }
        let host = format_ipv4(representative_host(ip & mask, mask))
        push_unique(fallback, host)
        if prefix_len(mask) <= 24 {
          push_unique(hosts, host)
        }
      }
    }
  }
  let endpoints = if hosts.length() > 0 { hosts } else { fallback }
  let flows : Array[FlowSpec] = []
  for src in endpoints {
    for dst in endpoints {
      if src == dst || flows.length() >= 256 {
        continue
      }
      flows.push({ from_ip: src, to_ip: dst, proto: "ip", dport: -1 })
      if flows.length() < 256 {
        flows.push({ from_ip: src, to_ip: dst, proto: "tcp", dport: 443 })
      }
    }
  }
  flows
}

// ---------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------

///|
/// Human-readable topology diff for change review.
pub fn render_topodiff_text(
  diff : TopologyDiff,
  before_name : String,
  after_name : String,
) -> String {
  let mut out = "CfgDoctor topology diff: " +
    before_name + " -> " + after_name + "\n"
  out = out + "\nDevices added (" + diff.devices_added.length().to_string() +
    "):\n"
  out = out + bullet_list(diff.devices_added, "no devices added")
  out = out + "\nDevices removed (" +
    diff.devices_removed.length().to_string() + "):\n"
  out = out + bullet_list(diff.devices_removed, "no devices removed")
  out = out + "\nStructural changes (" + diff.changes.length().to_string() +
    "):\n"
  out = out + bullet_list(diff.changes, "no structural changes")
  out = out + "\nRouting tables (" + diff.rib_changes.length().to_string() +
    "):\n"
  out = out + bullet_list(diff.rib_changes, "routing tables unchanged")
  out = out + "\nIssues introduced (" + diff.introduced.length().to_string() +
    "):\n"
  out = out + topo_issue_list(diff.introduced)
  out = out + "\nIssues resolved (" + diff.resolved.length().to_string() +
    "):\n"
  out = out + topo_issue_list(diff.resolved)
  out = out + "\nFlow impact (" + diff.flow_changes.length().to_string() +
    " changed of " + diff.probes.to_string() + " probes):\n"
  if diff.flow_changes.length() == 0 {
    out = out + "  no probe flow changed verdict or path\n"
  }
  for change in diff.flow_changes {
    out = out + "  [" + change.kind + "] " + flow_spec_text(change.flow) +
      ": " + change.before_verdict + " -> " + change.after_verdict +
      topo_chain_text(change) + "\n"
  }
  out = out + "\nVerdict: " +
    (if diff.regressions > 0 {
      "REGRESSION (" + diff.regressions.to_string() +
      " introduced error(s)/lost flow(s))"
    } else {
      "no regression"
    }) + "\n"
  out
}

///|
fn topo_chain_text(change : TopoFlowChange) -> String {
  if change.before_chain == change.after_chain {
    if change.before_chain == "" {
      ""
    } else {
      " (via " + change.before_chain + ")"
    }
  } else {
    " (" + shown(change.before_chain) + " => " +
    shown(change.after_chain) + ")"
  }
}

///|
fn topo_issue_list(findings : Array[TopologyIssue]) -> String {
  if findings.length() == 0 {
    return "  none\n"
  }
  let mut out = ""
  for finding in findings {
    out = out + "  - [" + finding.device + " " + finding.issue.severity +
      "] " + finding.issue.rule + " (line " +
      finding.issue.line.to_string() + "): " + finding.issue.message + "\n"
  }
  out
}

///|
/// Machine-readable topology diff (`cfgdoctor.topodiff/v1`) for CI
/// gates and agent repair loops: check `summary.regressions == 0`
/// before presenting a multi-device change.
pub fn render_topodiff_json(
  diff : TopologyDiff,
  before_name : String,
  after_name : String,
) -> String {
  let mut out = "{\n"
  out = out + "  \"schema\": \"cfgdoctor.topodiff/v1\",\n"
  out = out + "  \"before\": \"" + json_escape(before_name) + "\",\n"
  out = out + "  \"after\": \"" + json_escape(after_name) + "\",\n"
  out = out + "  \"summary\": {\"devices_added\": " +
    diff.devices_added.length().to_string() +
    ", \"devices_removed\": " + diff.devices_removed.length().to_string() +
    ", \"changes\": " + diff.changes.length().to_string() +
    ", \"rib_changes\": " + diff.rib_changes.length().to_string() +
    ", \"introduced\": " + diff.introduced.length().to_string() +
    ", \"resolved\": " + diff.resolved.length().to_string() +
    ", \"probes\": " + diff.probes.to_string() +
    ", \"flow_changes\": " + diff.flow_changes.length().to_string() +
    ", \"regressions\": " + diff.regressions.to_string() + "},\n"
  out = out + "  \"devices_added\": " +
    string_array_json(diff.devices_added) + ",\n"
  out = out + "  \"devices_removed\": " +
    string_array_json(diff.devices_removed) + ",\n"
  out = out + "  \"changes\": " + string_array_json(diff.changes) + ",\n"
  out = out + "  \"rib_changes\": " + string_array_json(diff.rib_changes) +
    ",\n"
  out = out + "  \"introduced\": " + topo_issues_json(diff.introduced) + ",\n"
  out = out + "  \"resolved\": " + topo_issues_json(diff.resolved) + ",\n"
  out = out + "  \"flow_changes\": ["
  let mut first = true
  for change in diff.flow_changes {
    if !first {
      out = out + ","
    }
    first = false
    out = out + "\n    {\"kind\": \"" + change.kind +
      "\", \"flow\": \"" + json_escape(flow_spec_text(change.flow)) +
      "\", \"before\": \"" + change.before_verdict +
      "\", \"after\": \"" + change.after_verdict +
      "\", \"before_chain\": \"" + json_escape(change.before_chain) +
      "\", \"after_chain\": \"" + json_escape(change.after_chain) + "\"}"
  }
  if diff.flow_changes.length() > 0 {
    out = out + "\n  "
  }
  out + "]\n}\n"
}

///|
fn topo_issues_json(findings : Array[TopologyIssue]) -> String {
  let mut out = "["
  let mut first = true
  for finding in findings {
    if !first {
      out = out + ","
    }
    first = false
    out = out + "\n    {\"device\": \"" + json_escape(finding.device) +
      "\", \"rule\": \"" + json_escape(finding.issue.rule) +
      "\", \"severity\": \"" + json_escape(finding.issue.severity) +
      "\", \"line\": " + finding.issue.line.to_string() +
      ", \"message\": \"" + json_escape(finding.issue.message) + "\"}"
  }
  if findings.length() > 0 {
    out = out + "\n  "
  }
  out + "]"
}
