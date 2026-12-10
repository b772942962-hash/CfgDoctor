///|
/// Static checks over a parsed configuration.
/// Each rule appends Issues with the source line, a plain-language
/// explanation, and a fix the user can paste back into the device.

///|
pub fn check_config(cfg : Config) -> Array[Issue] {
  let issues : Array[Issue] = []
  check_interfaces(cfg, issues)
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
