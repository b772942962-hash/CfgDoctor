///|
/// Per-rule configuration: enable/disable rules and override their
/// severity, so a team can gate CI on the rules it cares about
/// without forking the checker.
///
///   --disable missing-description,acl-unbound   (repeatable)
///   --only shutdown-with-ip,duplicate-ip         (repeatable)
///   --severity missing-description=error         (repeatable)
///   --severity acl-unbound=off
///
/// Semantics, deliberately strict so a typo cannot silently weaken
/// a gate:
/// - unknown rule names are a usage error, never ignored;
/// - --only and --disable may not name the same rule, and a rule
///   may not be given two different severity overrides;
/// - `off` in --severity is exactly --disable for that rule;
/// - severity overrides change exit codes, diff regression
///   counting and --agent obligation blocking, because all three
///   read the severity of the issues they are handed;
/// - --fix respects the same configuration: a disabled rule is
///   neither repaired nor listed as unresolved.
/// The canonical flags are echoed into --agent's verify/fix
/// commands, so an agent re-verifying under a relaxed gate cannot
/// accidentally claim the default gate passed.

///|
pub struct RuleConfig {
  disabled : Array[String]
  only : Array[String] // empty = every rule enabled
  override_rules : Array[String]
  override_severities : Array[String] // parallel to override_rules
}

///|
/// Every rule the checker can emit. Keep in sync with rules.mbt and
/// the README rule table; ruleconfig_test asserts each name here is
/// accepted and a bogus name is rejected.
pub fn all_rule_names() -> Array[String] {
  [
    "shutdown-with-ip", "duplicate-ip", "invalid-ip", "invalid-mask", "ip-is-network-address",
    "route-nexthop-unreachable", "route-nexthop-loop", "acl-undefined-reference",
    "acl-shadowed-entry", "acl-unbound", "duplicate-vlan", "vlan-interface-undefined",
    "missing-description", "missing-hostname", "ospf-missing-router-id", "ospf-invalid-router-id",
    "ospf-duplicate-router-id", "ospf-invalid-wildcard", "ospf-network-no-interface",
    "ospf-network-shutdown-only",
    "bgp-invalid-local-as", "bgp-invalid-neighbor", "bgp-neighbor-no-remote-as",
    "bgp-neighbor-is-local", "bgp-neighbor-unreachable", "bgp-ebgp-not-connected",
    "bgp-ibgp-no-update-source", "bgp-network-not-in-table",
    // Cross-device rules (topology.mbt), gated the same way.
    "topology-duplicate-hostname", "topology-duplicate-ip",
    "topology-duplicate-ospf-router-id", "topology-subnet-mask-mismatch",
    "topology-ospf-area-mismatch", "topology-bgp-remote-as-mismatch",
    "topology-bgp-neighbor-not-reciprocated",
  ]
}

///|
pub fn is_known_rule(rule : String) -> Bool {
  for name in all_rule_names() {
    if name == rule {
      return true
    }
  }
  false
}

///|
pub fn empty_rule_config() -> RuleConfig {
  { disabled: [], only: [], override_rules: [], override_severities: [], }
}

///|
fn contains_name(names : Array[String], name : String) -> Bool {
  for n in names {
    if n == name {
      return true
    }
  }
  false
}

///|
/// Parse the raw --disable/--only/--severity values collected by
/// the CLI. Returns (config, "") on success, (empty, message) on
/// the first validation error.
pub fn parse_rule_config(
  disable_specs : Array[String],
  only_specs : Array[String],
  severity_specs : Array[String],
) -> (RuleConfig, String) {
  let disabled : Array[String] = []
  let only : Array[String] = []
  let override_rules : Array[String] = []
  let override_severities : Array[String] = []
  for spec in disable_specs {
    for part in spec.split(",") {
      let rule = part.trim().to_owned()
      if rule == "" {
        return (empty_rule_config(), "--disable needs a rule name")
      }
      if !is_known_rule(rule) {
        return (empty_rule_config(), "unknown rule in --disable: " + rule)
      }
      if !contains_name(disabled, rule) {
        disabled.push(rule)
      }
    }
  }
  for spec in only_specs {
    for part in spec.split(",") {
      let rule = part.trim().to_owned()
      if rule == "" {
        return (empty_rule_config(), "--only needs a rule name")
      }
      if !is_known_rule(rule) {
        return (empty_rule_config(), "unknown rule in --only: " + rule)
      }
      if !contains_name(only, rule) {
        only.push(rule)
      }
    }
  }
  for spec in severity_specs {
    let parts : Array[String] = []
    for part in spec.split("=") {
      parts.push(part.to_owned())
    }
    if parts.length() != 2 {
      return (
        empty_rule_config(),
        "--severity needs <rule>=<error|warning|off>: " + spec,
      )
    }
    let rule = parts[0].trim().to_owned()
    let severity = parts[1].trim().to_owned()
    if !is_known_rule(rule) {
      return (empty_rule_config(), "unknown rule in --severity: " + rule)
    }
    if severity != "error" && severity != "warning" && severity != "off" {
      return (
        empty_rule_config(),
        "--severity for " + rule + " must be error, warning or off",
      )
    }
    let mut seen = ""
    for i = 0; i < override_rules.length(); i = i + 1 {
      if override_rules[i] == rule {
        seen = override_severities[i]
      }
    }
    if seen != "" && seen != severity {
      return (
        empty_rule_config(),
        "conflicting --severity for " + rule + ": " + seen + " vs " + severity,
      )
    }
    if seen == "" {
      override_rules.push(rule)
      override_severities.push(severity)
    }
  }
  for rule in only {
    if contains_name(disabled, rule) {
      return (empty_rule_config(), "rule is both --only and --disable: " + rule)
    }
  }
  for i = 0; i < override_rules.length(); i = i + 1 {
    let rule = override_rules[i]
    if override_severities[i] == "off" && contains_name(only, rule) {
      return (
        empty_rule_config(),
        "rule is both --only and --severity " + rule + "=off",
      )
    }
    if override_severities[i] != "off" && contains_name(disabled, rule) {
      return (
        empty_rule_config(),
        "rule is both --disable and --severity " +
        rule +
        "=" +
        override_severities[i],
      )
    }
  }
  ({ disabled, only, override_rules, override_severities, }, "")
}

///|
/// Whether `rule` survives this configuration at all.
pub fn rule_enabled(cfg : RuleConfig, rule : String) -> Bool {
  if contains_name(cfg.disabled, rule) {
    return false
  }
  if cfg.only.length() > 0 && !contains_name(cfg.only, rule) {
    return false
  }
  for i = 0; i < cfg.override_rules.length(); i = i + 1 {
    if cfg.override_rules[i] == rule && cfg.override_severities[i] == "off" {
      return false
    }
  }
  true
}

///|
/// Apply the configuration to a raw issue list: drop disabled /
/// not-in---only rules and rewrite severities. Issue order and all
/// other fields are preserved.
pub fn apply_rule_config(
  issues : Array[Issue],
  cfg : RuleConfig,
) -> Array[Issue] {
  let out : Array[Issue] = []
  for issue in issues {
    if !rule_enabled(cfg, issue.rule) {
      continue
    }
    let mut severity = issue.severity
    for i = 0; i < cfg.override_rules.length(); i = i + 1 {
      if cfg.override_rules[i] == issue.rule {
        severity = cfg.override_severities[i]
      }
    }
    out.push({
      rule: issue.rule,
      severity,
      line: issue.line,
      message: issue.message,
      fix: issue.fix,
    })
  }
  out
}

///|
/// Canonical flag text reproducing this configuration, for the
/// verify/fix commands --agent emits. "" for the default gate.
pub fn rule_config_flags(cfg : RuleConfig) -> String {
  let mut out = ""
  if cfg.only.length() > 0 {
    out = out + " --only " + join_names(cfg.only)
  }
  if cfg.disabled.length() > 0 {
    out = out + " --disable " + join_names(cfg.disabled)
  }
  for i = 0; i < cfg.override_rules.length(); i = i + 1 {
    out = out +
      " --severity " +
      cfg.override_rules[i] +
      "=" +
      cfg.override_severities[i]
  }
  out
}

///|
fn join_names(names : Array[String]) -> String {
  let mut out = ""
  for name in names {
    if out != "" {
      out = out + ","
    }
    out = out + name
  }
  out
}
