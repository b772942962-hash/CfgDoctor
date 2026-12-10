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
          fix: "ip address \{iface.ip} 255.255.255.0",
        })
      }
    }
  }
  // Rule: the same address assigned to two interfaces.
  for i = 0; i < cfg.interfaces.length(); i = i + 1 {
    for j = i + 1; j < cfg.interfaces.length(); j = j + 1 {
      let a = cfg.interfaces[i]
      let b = cfg.interfaces[j]
      if a.ip != "" && a.ip == b.ip {
        issues.push({
          rule: "duplicate-ip",
          severity: "error",
          line: b.ip_line,
          message: "address \{b.ip} is used by both \{a.name} and \{b.name}",
          fix: "interface \{b.name}\n ip address <unused-address> \{b.mask}",
        })
      }
    }
  }
}

///|
fn check_routes(cfg : Config, issues : Array[Issue]) -> Unit {
  for route in cfg.routes {
    let nexthop = parse_ipv4(route.nexthop)
    let mut reachable = false
    for iface in cfg.interfaces {
      if iface.ip != "" && !iface.shutdown {
        if
          in_subnet(nexthop, parse_ipv4(iface.ip), parse_ipv4(iface.mask)) {
          reachable = true
        }
      }
    }
    // Rule: next hop is not on any directly connected subnet, so the
    // route can never be installed.
    if !reachable {
      issues.push({
        rule: "route-nexthop-unreachable",
        severity: "error",
        line: route.line,
        message: "route to \{route.network}/\{route.mask} via \{route.nexthop}: next hop is not on any connected subnet",
        fix: "ip route \{route.network} \{route.mask} <nexthop-on-a-connected-subnet>",
      })
    }
  }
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
  for i = 0; i < cfg.vlans.length(); i = i + 1 {
    for j = i + 1; j < cfg.vlans.length(); j = j + 1 {
      if cfg.vlans[i].id == cfg.vlans[j].id {
        issues.push({
          rule: "duplicate-vlan",
          severity: "warning",
          line: cfg.vlans[j].line,
          message: "vlan \{cfg.vlans[j].id} is defined more than once",
          fix: "remove the duplicate vlan \{cfg.vlans[j].id} block",
        })
      }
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
