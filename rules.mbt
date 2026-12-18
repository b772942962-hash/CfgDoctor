///|
/// Static checks over a parsed configuration.
/// Each rule appends Issues with the source line, a plain-language
/// explanation, and a fix the user can paste back into the device.

///|
pub fn check_config(cfg : Config) -> Array[Issue] {
  let issues : Array[Issue] = []
  check_interfaces(cfg, issues)
  check_routes(cfg, issues)
  check_acls(cfg, issues)
  check_vlans(cfg, issues)
  check_references(cfg, issues)
  check_ospf(cfg, issues)
  check_bgp(cfg, issues)
  // Rule: no hostname makes the device hard to identify in audits.
  if cfg.hostname == "" {
    issues.push({
      rule: "missing-hostname",
      severity: "warning",
      line: 1,
      message: "configuration has no hostname",
      fix: "hostname <device-name>",
    })
  }
  issues
}

///|
fn check_interfaces(cfg : Config, issues : Array[Issue]) -> Unit {
  for iface in cfg.interfaces {
    // Rule: address configured but interface administratively down.
    if iface.ip != "" && iface.shutdown {
      issues.push({
        rule: "shutdown-with-ip",
        severity: "error",
        line: iface.ip_line,
        message: "interface \{iface.name} has address \{iface.ip} but is shutdown",
        fix: "interface \{iface.name}\n no shutdown",
      })
    }
    // Rule: malformed address or non-contiguous mask.
    if iface.ip != "" {
      let ip = parse_ipv4(iface.ip)
      let mask = parse_ipv4(iface.mask)
      if ip < 0L {
        issues.push({
          rule: "invalid-ip",
          severity: "error",
          line: iface.ip_line,
          message: "interface \{iface.name} has malformed address \{iface.ip}",
          fix: "ip address <valid-ip> <mask>",
        })
      } else if !is_valid_mask(mask) {
        issues.push({
          rule: "invalid-mask",
          severity: "error",
          line: iface.ip_line,
          message: "interface \{iface.name} mask \{iface.mask} is not a contiguous subnet mask",
          // No mask is suggested: without the addressing plan
          // there is no basis for picking one (a guessed /24
          // silently changes the subnet). Human decision.
          fix: "ip address \{iface.ip} <mask-from-the-addressing-plan>",
        })
      } else if prefix_len(mask) < 31 {
        // Rule: host address equals the subnet network or broadcast
        // address. /31 point-to-point and /32 host routes are exempt.
        let host_bits = ip & (4294967295L - mask)
        if host_bits == 0L || host_bits == 4294967295L - mask {
          issues.push({
            rule: "ip-is-network-address",
            severity: "error",
            line: iface.ip_line,
            message: "interface \{iface.name} address \{iface.ip}/\{prefix_len(mask)} is the subnet network or broadcast address",
            fix: "ip address <host-address-inside-the-subnet> \{iface.mask}",
          })
        }
      }
    }
  }
  // Rule: the same address assigned to two interfaces. One issue
  // per extra occurrence, naming the first interface that claimed
  // the address -- not one per pair: with n interfaces sharing an
  // address, pairwise reporting emits O(n^2) issues (a generated
  // or corrupted config with 1000 duplicates produced ~500k
  // issues and the report rendering ran out of memory), and the
  // extra copies carry no extra information.
  let seen_ips : Array[String] = []
  let seen_ip_owners : Array[String] = []
  for iface in cfg.interfaces {
    if iface.ip == "" {
      continue
    }
    let mut owner = ""
    let mut found = false
    for i = 0; i < seen_ips.length(); i = i + 1 {
      if seen_ips[i] == iface.ip {
        owner = seen_ip_owners[i]
        found = true
      }
    }
    if !found {
      seen_ips.push(iface.ip)
      seen_ip_owners.push(iface.name)
    } else {
      issues.push({
        rule: "duplicate-ip",
        severity: "error",
        line: iface.ip_line,
        message: "address \{iface.ip} is used by both \{owner} and \{iface.name}",
        fix: "interface \{iface.name}\n ip address <unused-address> \{iface.mask}",
      })
    }
  }
}

///|
fn check_routes(cfg : Config, issues : Array[Issue]) -> Unit {
  for route in cfg.routes {
    // A next hop does not have to sit on a connected subnet:
    // recursive static routes resolve it through other static
    // routes (including a default route) until it lands on one.
    // Only report when that chain dead-ends or loops.
    let status = resolve_nexthop(cfg, route)
    if status == "loop" {
      issues.push({
        rule: "route-nexthop-loop",
        severity: "error",
        line: route.line,
        message: "route to \{route.network}/\{route.mask} via \{route.nexthop}: recursive next-hop resolution loops and never reaches a connected subnet",
        fix: "break the recursion: point one route in the chain at a next hop on a connected subnet",
      })
    } else if status != "ok" {
      issues.push({
        rule: "route-nexthop-unreachable",
        severity: "error",
        line: route.line,
        message: "route to \{route.network}/\{route.mask} via \{route.nexthop}: next hop is on no connected subnet and no other static route resolves it",
        fix: "ip route \{route.network} \{route.mask} <nexthop-on-a-connected-subnet-or-resolvable-via-another-route>",
      })
    }
  }
}

///|
/// Resolve a static-route next hop the way the RIB would:
/// "ok" when the chain of static routes (longest-prefix match at
/// each step, default route included) ends on a connected subnet
/// of an up interface, "loop" when resolution revisits a next
/// hop, "unreachable" when no connected subnet and no covering
/// static route exists. Shutdown interfaces install no connected
/// route, so their subnets do not terminate the chain. Dynamic
/// protocols (OSPF/BGP) are not modeled here: a next hop that
/// only a dynamic route would resolve is reported unreachable,
/// which the README documents as a single-device assumption.
fn resolve_nexthop(cfg : Config, origin : RouteCfg) -> String {
  let nexthop = parse_ipv4(origin.nexthop)
  if nexthop < 0L {
    return "unreachable"
  }
  let visited : Array[Int64] = []
  let mut current = nexthop
  // Each step consumes one distinct next hop, so routes+1 steps
  // always suffice to reach a verdict.
  for step = 0; step <= cfg.routes.length(); step = step + 1 {
    for iface in cfg.interfaces {
      if iface.ip != "" && !iface.shutdown {
        let mask = parse_ipv4(iface.mask)
        if is_valid_mask(mask) &&
          in_subnet(current, parse_ipv4(iface.ip), mask) {
          return "ok"
        }
      }
    }
    if visited.contains(current) {
      return "loop"
    }
    visited.push(current)
    // Longest-prefix match among static routes covering current.
    let mut best_len = -1
    let mut best_nexthop = -1L
    for route in cfg.routes {
      // The route under test is not installed yet, so it cannot
      // resolve its own next hop at the first step; a covering
      // default route still can. Later steps may revisit it,
      // which is exactly the mutual-recursion loop case.
      if step == 0 && route.line == origin.line {
        continue
      }
      let mask = parse_ipv4(route.mask)
      if is_valid_mask(mask) &&
        in_subnet(current, parse_ipv4(route.network), mask) &&
        prefix_len(mask) > best_len {
        best_len = prefix_len(mask)
        best_nexthop = parse_ipv4(route.nexthop)
      }
    }
    if best_len < 0 || best_nexthop < 0L {
      return "unreachable"
    }
    current = best_nexthop
  }
  "loop"
}

///|
fn check_acls(cfg : Config, issues : Array[Issue]) -> Unit {
  // Rule: entries after a deny-any in the same ACL can never match.
  let shadowed_by : Array[String] = []
  for entry in cfg.acl_entries {
    if shadowed_by.contains(entry.acl) {
      issues.push({
        rule: "acl-shadowed-entry",
        severity: "warning",
        line: entry.line,
        message: "access-list \{entry.acl} entry is unreachable: an earlier deny ip any any matches everything",
        fix: "move this entry above the deny ip any any line, or remove it",
      })
    }
    if entry.action == "deny" && entry.rest == "ip any any" {
      shadowed_by.push(entry.acl)
    }
  }
  // Rule: ACL defined but never bound to an interface does nothing.
  let seen : Array[String] = []
  for entry in cfg.acl_entries {
    if seen.contains(entry.acl) {
      continue
    }
    seen.push(entry.acl)
    let mut bound = false
    for iface in cfg.interfaces {
      if iface.acl_in == entry.acl || iface.acl_out == entry.acl {
        bound = true
      }
    }
    if !bound {
      issues.push({
        rule: "acl-unbound",
        severity: "warning",
        line: entry.line,
        message: "access-list \{entry.acl} is defined but not applied to any interface",
        fix: "interface <name>\n ip access-group \{entry.acl} in",
      })
    }
  }
}

///|
fn check_vlans(cfg : Config, issues : Array[Issue]) -> Unit {
  // One issue per extra definition (see duplicate-ip: pairwise
  // reporting is O(n^2) issues on generated/corrupted input).
  let seen_vlans : Array[Int] = []
  for vlan in cfg.vlans {
    if seen_vlans.contains(vlan.id) {
      issues.push({
        rule: "duplicate-vlan",
        severity: "warning",
        line: vlan.line,
        message: "vlan \{vlan.id} is defined more than once",
        fix: "remove the duplicate vlan \{vlan.id} block",
      })
    } else {
      seen_vlans.push(vlan.id)
    }
  }
  // Rule: addressed interface without a description is hard to audit.
  for iface in cfg.interfaces {
    if iface.ip != "" && iface.description == "" {
      issues.push({
        rule: "missing-description",
        severity: "warning",
        line: iface.line,
        message: "interface \{iface.name} has no description",
        fix: "interface \{iface.name}\n description <purpose-of-this-link>",
      })
    }
  }
}

///|
/// Cross-reference checks: names used in one place must be defined
/// in another.
fn check_references(cfg : Config, issues : Array[Issue]) -> Unit {
  let defined_acls : Array[String] = []
  for entry in cfg.acl_entries {
    if !defined_acls.contains(entry.acl) {
      defined_acls.push(entry.acl)
    }
  }
  for iface in cfg.interfaces {
    // Rule: access-group pointing at an ACL that does not exist.
    if iface.acl_in != "" && !defined_acls.contains(iface.acl_in) {
      issues.push({
        rule: "acl-undefined-reference",
        severity: "error",
        line: iface.acl_in_line,
        message: "interface \{iface.name} applies access-list \{iface.acl_in} inbound, but it is never defined",
        fix: "access-list \{iface.acl_in} permit <traffic-to-allow>",
      })
    }
    if iface.acl_out != "" && !defined_acls.contains(iface.acl_out) {
      issues.push({
        rule: "acl-undefined-reference",
        severity: "error",
        line: iface.acl_out_line,
        message: "interface \{iface.name} applies access-list \{iface.acl_out} outbound, but it is never defined",
        fix: "access-list \{iface.acl_out} permit <traffic-to-allow>",
      })
    }
    // Rule: SVI for a VLAN that is not defined anywhere.
    let vlan_id = vlan_interface_id(iface.name)
    if vlan_id > 0 {
      let mut defined = false
      for vlan in cfg.vlans {
        if vlan.id == vlan_id {
          defined = true
        }
      }
      if !defined {
        issues.push({
          rule: "vlan-interface-undefined",
          severity: "warning",
          line: iface.line,
          message: "interface \{iface.name} exists but vlan \{vlan_id} is not defined",
          fix: "vlan \{vlan_id}",
        })
      }
    }
  }
}

///|
/// "Vlan10" -> 10, anything else -> -1.
fn vlan_interface_id(name : String) -> Int {
  if name.has_prefix("Vlan") && name.length() > 4 {
    parse_uint(name[4:].to_owned())
  } else {
    -1
  }
}

///|
/// OSPF checks: a process without a stable router-id, malformed
/// wildcard masks, and network statements that match no interface
/// (the classic "OSPF is configured but no adjacency forms" cause).
fn check_ospf(cfg : Config, issues : Array[Issue]) -> Unit {
  for proc in cfg.ospf {
    if proc.router_id == "" {
      issues.push({
        rule: "ospf-missing-router-id",
        severity: "warning",
        line: proc.line,
        message: "router ospf \{proc.process_id} has no router-id; the highest interface address will be used and may change",
        fix: "router ospf \{proc.process_id}\n router-id <stable-ip>",
      })
    } else if parse_ipv4(proc.router_id) < 0L {
      issues.push({
        rule: "ospf-invalid-router-id",
        severity: "error",
        line: proc.router_id_line,
        message: "router ospf \{proc.process_id} router-id \{proc.router_id} is not a valid IPv4 address",
        fix: "router-id <valid-ip>",
      })
    }
    for net in proc.networks {
      let wildcard = parse_ipv4(net.wildcard)
      // A wildcard mask must be of the form 2^k - 1 (low bits set),
      // e.g. 0.0.0.255; 0.0.255.0 almost always means the author
      // pasted a subnet mask by mistake.
      if wildcard < 0L || (wildcard & (wildcard + 1L)) != 0L {
        issues.push({
          rule: "ospf-invalid-wildcard",
          severity: "error",
          line: net.line,
          message: "ospf network \{net.network} wildcard \{net.wildcard} is not a valid wildcard mask",
          fix: "network \{net.network} 0.0.0.255 area \{net.area}",
        })
        continue
      }
      let network = parse_ipv4(net.network)
      let mut matched = false
      let mut matched_up = false
      for iface in cfg.interfaces {
        if iface.ip != "" {
          let ip = parse_ipv4(iface.ip)
          if ip >= 0L && (ip & (4294967295L - wildcard)) ==
            (network & (4294967295L - wildcard)) {
            matched = true
            if !iface.shutdown {
              matched_up = true
            }
          }
        }
      }
      if matched && !matched_up {
        // The statement is aimed at a real interface, but that
        // interface is shutdown: OSPF cannot form an adjacency on
        // a down link, and the cause (shutdown) differs from a
        // mistyped network statement, so report it separately.
        issues.push({
          rule: "ospf-network-shutdown-only",
          severity: "warning",
          line: net.line,
          message: "ospf network \{net.network} \{net.wildcard} area \{net.area} matches only shutdown interface(s); no adjacency can form until one is brought up",
          fix: "no shutdown  (on the matched interface, or remove the network statement)",
        })
      }
      if !matched {
        issues.push({
          rule: "ospf-network-no-interface",
          severity: "warning",
          line: net.line,
          message: "ospf network \{net.network} \{net.wildcard} area \{net.area} matches no interface address; OSPF will not run on any link for this statement",
          fix: "network <connected-subnet> <wildcard> area \{net.area}",
        })
      }
    }
  }
  // Two OSPF processes sharing one router-id confuse adjacency
  // state. One issue per extra process (see duplicate-ip).
  let seen_rids : Array[String] = []
  let seen_rid_owners : Array[Int] = []
  for proc in cfg.ospf {
    if proc.router_id == "" {
      continue
    }
    let mut owner = -1
    let mut found = false
    for i = 0; i < seen_rids.length(); i = i + 1 {
      if seen_rids[i] == proc.router_id {
        owner = seen_rid_owners[i]
        found = true
      }
    }
    if !found {
      seen_rids.push(proc.router_id)
      seen_rid_owners.push(proc.process_id)
    } else {
      issues.push({
        rule: "ospf-duplicate-router-id",
        severity: "error",
        line: proc.router_id_line,
        message: "router-id \{proc.router_id} is used by both ospf \{owner} and ospf \{proc.process_id}",
        fix: "router ospf \{proc.process_id}\n router-id <unique-ip>",
      })
    }
  }
}

///|
/// BGP checks: neighbors that can never establish (no remote-as,
/// malformed address, neighbor address equal to a local interface),
/// iBGP peers without update-source (session flaps when the egress
/// interface changes), and advertised networks with no matching
/// route/interface.
fn check_bgp(cfg : Config, issues : Array[Issue]) -> Unit {
  for bgp in cfg.bgp {
    if bgp.local_as <= 0 {
      issues.push({
        rule: "bgp-invalid-local-as",
        severity: "error",
        line: bgp.line,
        message: "router bgp has invalid local AS number",
        fix: "router bgp <local-as>",
      })
    }
    for n in bgp.neighbors {
      if parse_ipv4(n.ip) < 0L {
        issues.push({
          rule: "bgp-invalid-neighbor",
          severity: "error",
          line: n.line,
          message: "bgp neighbor \{n.ip} is not a valid IPv4 address",
          fix: "neighbor <peer-ip> remote-as <as>",
        })
        continue
      }
      if n.remote_as < 0 {
        issues.push({
          rule: "bgp-neighbor-no-remote-as",
          severity: "error",
          line: n.line,
          message: "bgp neighbor \{n.ip} has no remote-as; the session can never establish",
          fix: "neighbor \{n.ip} remote-as <peer-as>",
        })
        continue
      }
      // Peering with our own interface address is always a typo.
      for iface in cfg.interfaces {
        if iface.ip == n.ip {
          issues.push({
            rule: "bgp-neighbor-is-local",
            severity: "error",
            line: n.line,
            message: "bgp neighbor \{n.ip} is the address of local interface \{iface.name}",
            fix: "neighbor <peer-ip> remote-as \{n.remote_as}",
          })
        }
      }
      // Neighbour reachability against the installed RIB
      // (connected + static). No route at all means the TCP
      // session to the peer can never start — unless an IGP in
      // this same config could carry the peer address (the usual
      // iBGP-loopback-via-OSPF design), in which case the single
      // config does not determine reachability and we stay silent
      // rather than guess. An eBGP peer reached only via a static
      // route (default included) is not directly connected, so
      // the session needs ebgp-multihop (not parsed/modelled) or
      // it will not establish at TTL 1.
      let table = build_routing_table(cfg)
      match lookup_route(table, parse_ipv4(n.ip)) {
        None =>
          if cfg.ospf.length() == 0 {
            issues.push({
              rule: "bgp-neighbor-unreachable",
              severity: "error",
              line: n.line,
              message: "bgp neighbor \{n.ip} has no route in the routing table (no connected subnet or static route covers it, and no OSPF process could carry it); the session can never establish",
              fix: "ip route <peer-subnet> <mask> <next-hop>  (or fix the neighbor address / bring up the peering interface)",
            })
          }
        Some(entry) =>
          if entry.kind == "static" && bgp.local_as > 0 &&
            n.remote_as != bgp.local_as {
            issues.push({
              rule: "bgp-ebgp-not-connected",
              severity: "warning",
              line: n.line,
              message: "eBGP neighbor \{n.ip} (AS \{n.remote_as}) is reached via \{describe_route(entry)}, not a directly connected subnet; without ebgp-multihop the session will not establish",
              fix: "neighbor \{n.ip} ebgp-multihop <ttl>  (if multihop peering is intended)",
            })
          }
      }
      // iBGP without update-source: session source follows egress
      // interface and drops when routing changes.
      if n.remote_as == bgp.local_as && n.update_source == "" {
        issues.push({
          rule: "bgp-ibgp-no-update-source",
          severity: "warning",
          line: n.remote_as_line,
          message: "iBGP neighbor \{n.ip} (AS \{n.remote_as}) has no update-source; the session may flap when the egress interface changes",
          fix: "neighbor \{n.ip} update-source Loopback0",
        })
      }
    }
    // Advertised network must exist locally (interface subnet or
    // static route), otherwise BGP silently does not originate it.
    for network in bgp.networks {
      // Stored as "<addr>" or "<addr> mask-form <mask>" (see parse.mbt:
      // "<addr> <mask>"); with a mask the RIB must hold that exact
      // prefix, without one any connected/static entry for the
      // network address counts.
      let parts = tokenize(network)
      let target = parse_ipv4(parts[0])
      let want_mask = if parts.length() >= 2 {
        parse_ipv4(parts[1])
      } else {
        -1L
      }
      let mut present = false
      for iface in cfg.interfaces {
        let mask = parse_ipv4(iface.mask)
        if iface.ip != "" && is_valid_mask(mask) &&
          (target & mask) == (parse_ipv4(iface.ip) & mask) &&
          (want_mask < 0L || want_mask == mask) {
          present = true
        }
      }
      for route in cfg.routes {
        if route.network == parts[0] &&
          (want_mask < 0L || parse_ipv4(route.mask) == want_mask) {
          present = true
        }
      }
      if !present {
        issues.push({
          rule: "bgp-network-not-in-table",
          severity: "warning",
          line: bgp.line,
          message: "bgp network \{network} matches no connected subnet or static route; it will not be advertised",
          fix: "ip route \{network} <mask> Null0  (or remove the network statement)",
        })
      }
    }
  }
}
