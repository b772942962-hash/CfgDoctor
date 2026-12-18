///|
/// Cross-device topology consistency: the checks no single config
/// can see. `check_config` reads one device; `path` simulates one
/// flow across devices. This module compares the supplied devices
/// against each other — duplicate addresses / router-ids /
/// hostnames, subnet-mask and OSPF-area agreement on shared links,
/// and BGP neighbour symmetry (remote-as matches the peer's local
/// AS, and the peer points back).
///
/// Boundary, stated plainly: the supplied configs are treated as
/// one topology. A BGP neighbour whose address belongs to no
/// supplied device is outside the model and stays silent (it may
/// be an ISP peer). Two interfaces are treated as sharing a link
/// when at least one of them considers the other on-link; separate
/// sites that happen to reuse a private subnet must therefore not
/// be mixed into one `topology` run. Where the configs do not
/// determine a verdict (e.g. two equally specific OSPF network
/// statements naming different areas for one interface) the check
/// stays silent instead of guessing, matching the single-device
/// rules' no-guess discipline.

///|
/// One cross-device finding, attributed to the device whose config
/// line it points at (the peer device is named in the message).
pub(all) struct TopologyIssue {
  device : String
  issue : Issue
}

///|
fn topology_issue(
  device : String,
  rule : String,
  severity : String,
  line : Int,
  message : String,
  fix : String,
) -> TopologyIssue {
  { device, issue: { rule, severity, line, message, fix } }
}

///|
/// All cross-device consistency findings for `devices`, in a
/// stable order: identity collisions, shared-link agreement, then
/// BGP symmetry.
pub fn check_topology(devices : Array[DeviceCfg]) -> Array[TopologyIssue] {
  let out : Array[TopologyIssue] = []
  check_topology_identity(devices, out)
  check_topology_links(devices, out)
  check_topology_bgp(devices, out)
  out
}

///|
/// `check_topology` under a rule configuration: disabled rules are
/// dropped and severities rewritten, exactly as for single-device
/// diagnosis, so `--disable`/`--only`/`--severity` gate topology
/// findings in CI the same way.
pub fn check_topology_with(
  devices : Array[DeviceCfg],
  rule_cfg : RuleConfig,
) -> Array[TopologyIssue] {
  let out : Array[TopologyIssue] = []
  for finding in check_topology(devices) {
    let kept = apply_rule_config([finding.issue], rule_cfg)
    if kept.length() > 0 {
      out.push({ device: finding.device, issue: kept[0] })
    }
  }
  out
}

///|
/// Identity collisions across devices: hostname, interface
/// address, OSPF router-id. One issue per extra occurrence naming
/// the first claimant — never one per pair (see duplicate-ip in
/// rules.mbt for the quadratic-reporting failure this avoids).
fn check_topology_identity(
  devices : Array[DeviceCfg],
  out : Array[TopologyIssue],
) -> Unit {
  let seen_hostnames : Array[String] = []
  let seen_hostname_owners : Array[String] = []
  let seen_ips : Array[String] = []
  let seen_ip_owners : Array[String] = [] // "device interface"
  let seen_ip_devices : Array[Int] = []
  let seen_rids : Array[String] = []
  let seen_rid_owners : Array[String] = []
  let seen_rid_devices : Array[Int] = []
  for d = 0; d < devices.length(); d = d + 1 {
    let device = devices[d]
    let hostname = device.cfg.hostname
    if hostname != "" {
      let mut owner = ""
      for i = 0; i < seen_hostnames.length(); i = i + 1 {
        if seen_hostnames[i] == hostname {
          owner = seen_hostname_owners[i]
        }
      }
      if owner == "" {
        seen_hostnames.push(hostname)
        seen_hostname_owners.push(device.name)
      } else if owner != device.name {
        out.push(topology_issue(
          device.name, "topology-duplicate-hostname", "warning", 1,
          "hostname \{hostname} is used by both \{owner} and \{device.name}; logs and audits cannot tell the devices apart",
          "hostname <unique-device-name>",
        ))
      }
    }
    for iface in device.cfg.interfaces {
      if iface.ip == "" || parse_ipv4(iface.ip) < 0L {
        continue
      }
      let mut owner = ""
      let mut owner_device = -1
      for i = 0; i < seen_ips.length(); i = i + 1 {
        if seen_ips[i] == iface.ip {
          owner = seen_ip_owners[i]
          owner_device = seen_ip_devices[i]
        }
      }
      if owner_device < 0 {
        seen_ips.push(iface.ip)
        seen_ip_owners.push(device.name + " " + iface.name)
        seen_ip_devices.push(d)
      } else if owner_device != d {
        // Same-device duplicates are duplicate-ip's job; reporting
        // them here too would double-count one mistake.
        out.push(topology_issue(
          device.name, "topology-duplicate-ip", "error", iface.ip_line,
          "address \{iface.ip} is configured on both \{owner} and \{device.name} \{iface.name}; ARP/ND will flap between the devices and forwarding to it is ambiguous",
          "interface \{iface.name}\n ip address <unused-address> \{iface.mask}",
        ))
      }
    }
    for proc in device.cfg.ospf {
      if proc.router_id == "" || parse_ipv4(proc.router_id) < 0L {
        continue
      }
      let mut owner = ""
      let mut owner_device = -1
      for i = 0; i < seen_rids.length(); i = i + 1 {
        if seen_rids[i] == proc.router_id {
          owner = seen_rid_owners[i]
          owner_device = seen_rid_devices[i]
        }
      }
      if owner_device < 0 {
        seen_rids.push(proc.router_id)
        seen_rid_owners.push(device.name)
        seen_rid_devices.push(d)
      } else if owner_device != d {
        out.push(topology_issue(
          device.name, "topology-duplicate-ospf-router-id", "error",
          proc.router_id_line,
          "ospf router-id \{proc.router_id} is used by both \{owner} and \{device.name}; OSPF adjacencies between them will not form correctly",
          "router ospf \{proc.process_id}\n router-id <unique-ip>",
        ))
      }
    }
  }
}

///|
/// The OSPF area an interface runs in, per the most specific
/// (smallest-wildcard) network statement matching its address —
/// the same most-specific-match reading the single-device rules
/// assume. "" when OSPF does not cover the interface, or when two
/// equally specific statements disagree (not determined by the
/// config alone, so the caller stays silent). Areas are normalized
/// so "0" and "0.0.0.0" compare equal.
fn ospf_area_for(cfg : Config, iface : InterfaceCfg) -> String {
  ospf_cover_for(cfg, iface).0
}

///|
/// Like `ospf_area_for`, but also returns the line of the network
/// statement that covers the interface (0 when uncovered/ambiguous)
/// so learned routes can cite the config line that caused them.
fn ospf_cover_for(cfg : Config, iface : InterfaceCfg) -> (String, Int) {
  let ip = parse_ipv4(iface.ip)
  if ip < 0L {
    return ("", 0)
  }
  let mut best_wildcard = -1L
  let mut best_area = ""
  let mut best_line = 0
  let mut ambiguous = false
  for proc in cfg.ospf {
    for net in proc.networks {
      let wildcard = parse_ipv4(net.wildcard)
      let network = parse_ipv4(net.network)
      if wildcard < 0L || network < 0L ||
        (wildcard & (wildcard + 1L)) != 0L {
        continue
      }
      if (ip & (4294967295L - wildcard)) !=
        (network & (4294967295L - wildcard)) {
        continue
      }
      let area = normalize_ospf_area(net.area)
      if area == "" {
        continue
      }
      if best_wildcard < 0L || wildcard < best_wildcard {
        best_wildcard = wildcard
        best_area = area
        best_line = net.line
        ambiguous = false
      } else if wildcard == best_wildcard && area != best_area {
        ambiguous = true
      }
    }
  }
  if ambiguous {
    ("", 0)
  } else {
    (best_area, best_line)
  }
}

///|
/// "0" -> "0.0.0.0", "1" -> "0.0.0.1", dotted form unchanged;
/// "" when the area text is neither.
fn normalize_ospf_area(area : String) -> String {
  let dotted = parse_ipv4(area)
  if dotted >= 0L {
    return format_ipv4(dotted)
  }
  let plain = parse_uint(area)
  if plain >= 0 {
    return format_ipv4(plain.to_int64())
  }
  ""
}

///|
/// Shared-link agreement: for every pair of addressed, up
/// interfaces on different devices where at least one side
/// considers the other on-link, the subnet masks must agree and —
/// when both sides run OSPF on the link — the areas must match,
/// or no adjacency forms. Shutdown interfaces are skipped: the
/// single-device rules already report the down link, and area
/// agreement on a down link is latent, not the active fault.
fn check_topology_links(
  devices : Array[DeviceCfg],
  out : Array[TopologyIssue],
) -> Unit {
  // One finding per (device pair, link, rule): with n interfaces
  // per device on one mismatched segment, per-interface-pair
  // reporting is O(n^2) findings carrying no extra information
  // (the same quadratic blow-up duplicate-ip once had).
  let reported : Array[String] = []
  for i = 0; i < devices.length(); i = i + 1 {
    for j = i + 1; j < devices.length(); j = j + 1 {
      let a_dev = devices[i]
      let b_dev = devices[j]
      for a in a_dev.cfg.interfaces {
        for b in b_dev.cfg.interfaces {
          if a.ip == "" || b.ip == "" || a.shutdown || b.shutdown ||
            a.ip == b.ip {
            continue
          }
          let a_ip = parse_ipv4(a.ip)
          let b_ip = parse_ipv4(b.ip)
          let a_mask = parse_ipv4(a.mask)
          let b_mask = parse_ipv4(b.mask)
          if a_ip < 0L || b_ip < 0L || !is_valid_mask(a_mask) ||
            !is_valid_mask(b_mask) {
            continue
          }
          let a_sees_b = in_subnet(b_ip, a_ip, a_mask)
          let b_sees_a = in_subnet(a_ip, b_ip, b_mask)
          if !a_sees_b && !b_sees_a {
            continue
          }
          let wider_mask = if a_mask < b_mask { a_mask } else { b_mask }
          let link_key = "\{i}|\{j}|" +
            format_ipv4(a_ip & wider_mask) + "/" +
            prefix_len(wider_mask).to_string()
          if a_mask != b_mask &&
            !reported.contains(link_key + "|mask") {
            reported.push(link_key + "|mask")
            let asymmetry = if a_sees_b && b_sees_a {
              "both sides see each other on-link, but the subnet boundary (broadcast, connected route) differs"
            } else if a_sees_b {
              "\{a_dev.name} sees \{b.ip} on-link but \{b_dev.name} does not see \{a.ip} on-link, so return traffic is routed elsewhere or dropped"
            } else {
              "\{b_dev.name} sees \{a.ip} on-link but \{a_dev.name} does not see \{b.ip} on-link, so return traffic is routed elsewhere or dropped"
            }
            out.push(topology_issue(
              a_dev.name, "topology-subnet-mask-mismatch", "warning",
              a.ip_line,
              "shared link \{a_dev.name} \{a.name} \{a.ip}/\{prefix_len(a_mask)} vs \{b_dev.name} \{b.name} \{b.ip}/\{prefix_len(b_mask)}: subnet masks disagree; " +
              asymmetry,
              "make both ends use the mask from the addressing plan",
            ))
          }
          let a_area = ospf_area_for(a_dev.cfg, a)
          let b_area = ospf_area_for(b_dev.cfg, b)
          if a_area != "" && b_area != "" && a_area != b_area &&
            !reported.contains(link_key + "|area|" + a_area + "|" + b_area) {
            reported.push(link_key + "|area|" + a_area + "|" + b_area)
            out.push(topology_issue(
              a_dev.name, "topology-ospf-area-mismatch", "error", a.ip_line,
              "shared link \{a_dev.name} \{a.name} (\{a.ip}) runs OSPF area \{a_area} but \{b_dev.name} \{b.name} (\{b.ip}) runs area \{b_area}; no adjacency will form on this link",
              "align the area on both ends: network <link-subnet> <wildcard> area <agreed-area>",
            ))
          }
        }
      }
    }
  }
}

///|
/// BGP neighbour symmetry. Only neighbours whose address is owned
/// by another supplied device are judged; a neighbour outside the
/// supplied set (ISP peer, unsupplied router) is not guessed at.
/// Dynamic neighbour listen ranges are not parsed, so a missing
/// reciprocal statement is a warning naming that escape hatch,
/// while a remote-as that contradicts the peer's own local AS is
/// an error: the OPEN message will be rejected as written.
fn check_topology_bgp(
  devices : Array[DeviceCfg],
  out : Array[TopologyIssue],
) -> Unit {
  for i = 0; i < devices.length(); i = i + 1 {
    let a_dev = devices[i]
    for bgp in a_dev.cfg.bgp {
      for n in bgp.neighbors {
        if parse_ipv4(n.ip) < 0L {
          continue
        }
        // Which supplied device owns the neighbour address?
        let mut peer = -1
        for j = 0; j < devices.length(); j = j + 1 {
          if j == i {
            continue
          }
          for iface in devices[j].cfg.interfaces {
            if iface.ip == n.ip {
              peer = j
            }
          }
        }
        if peer < 0 {
          continue
        }
        let b_dev = devices[peer]
        if b_dev.cfg.bgp.length() == 0 {
          out.push(topology_issue(
            a_dev.name, "topology-bgp-neighbor-not-reciprocated", "error",
            n.line,
            "bgp neighbor \{n.ip} is \{b_dev.name}, but \{b_dev.name} has no router bgp configuration; the session can never establish",
            "configure router bgp on \{b_dev.name} with a reciprocal neighbor statement, or remove this neighbor",
          ))
          continue
        }
        let peer_as = b_dev.cfg.bgp[0].local_as
        if n.remote_as > 0 && peer_as > 0 && n.remote_as != peer_as {
          out.push(topology_issue(
            a_dev.name, "topology-bgp-remote-as-mismatch", "error", n.line,
            "bgp neighbor \{n.ip} (\{b_dev.name}) is configured with remote-as \{n.remote_as}, but \{b_dev.name} runs router bgp \{peer_as}; the session will be rejected",
            "neighbor \{n.ip} remote-as \{peer_as}",
          ))
        }
        // Reciprocal: does the peer neighbour any address of A?
        let mut reciprocated = false
        for peer_bgp in b_dev.cfg.bgp {
          for peer_n in peer_bgp.neighbors {
            for iface in a_dev.cfg.interfaces {
              if iface.ip != "" && peer_n.ip == iface.ip {
                reciprocated = true
              }
            }
          }
        }
        if !reciprocated {
          out.push(topology_issue(
            a_dev.name, "topology-bgp-neighbor-not-reciprocated",
            "warning", n.line,
            "bgp neighbor \{n.ip} (\{b_dev.name}) has no reciprocal neighbor statement on \{b_dev.name} pointing back at \{a_dev.name}; unless \{b_dev.name} uses a dynamic listen range (not modelled), the session will not establish",
            "on \{b_dev.name}: neighbor <\{a_dev.name}-address> remote-as \{bgp.local_as}",
          ))
        }
      }
    }
  }
}

///|
/// Process exit code for topology findings: 1 when any
/// error-severity finding is present, 0 otherwise.
pub fn topology_exit_code(findings : Array[TopologyIssue]) -> Int {
  for finding in findings {
    if finding.issue.severity == "error" {
      return 1
    }
  }
  0
}

///|
/// Human-readable topology report, one block per finding with the
/// device and line it points at.
pub fn render_topology_text(
  devices : Array[DeviceCfg],
  findings : Array[TopologyIssue],
) -> String {
  if findings.length() == 0 {
    return "CfgDoctor topology: no cross-device issues found across \{devices.length()} device(s).\n"
  }
  let out = StringBuilder()
  out.write_string(
    "CfgDoctor topology found \{findings.length()} cross-device issue(s) across \{devices.length()} device(s):\n",
  )
  for finding in findings {
    out.write_string(
      "\n[\{finding.device} line \{finding.issue.line}] \{finding.issue.severity} (\{finding.issue.rule}): \{finding.issue.message}\n" +
      "  fix: " + finding.issue.fix + "\n",
    )
  }
  out.to_string()
}

///|
/// Machine-readable topology report (cfgdoctor.topology/v1) for
/// editors, CI and LLM/agent tooling.
pub fn render_topology_json(
  devices : Array[DeviceCfg],
  findings : Array[TopologyIssue],
) -> String {
  let out = StringBuilder()
  out.write_string("{\"schema\": \"cfgdoctor.topology/v1\", \"devices\": [")
  let mut first = true
  for device in devices {
    if !first {
      out.write_string(", ")
    }
    first = false
    out.write_string("\"" + json_escape(device.name) + "\"")
  }
  let mut errors = 0
  for finding in findings {
    if finding.issue.severity == "error" {
      errors = errors + 1
    }
  }
  out.write_string(
    "], \"summary\": {\"issues\": \{findings.length()}, \"errors\": \{errors}}, \"issues\": [",
  )
  first = true
  for finding in findings {
    if !first {
      out.write_string(",")
    }
    first = false
    out.write_string(
      "\n  {\"device\": \"" + json_escape(finding.device) +
      "\", \"rule\": \"" + json_escape(finding.issue.rule) +
      "\", \"severity\": \"" + json_escape(finding.issue.severity) +
      "\", \"line\": " + finding.issue.line.to_string() +
      ", \"message\": \"" + json_escape(finding.issue.message) +
      "\", \"fix\": \"" + json_escape(finding.issue.fix) + "\"}",
    )
  }
  if findings.length() > 0 {
    out.write_string("\n")
  }
  out.write_string("]}\n")
  out.to_string()
}
