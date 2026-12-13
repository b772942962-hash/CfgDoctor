///|
/// Automatic repair: rewrite config text so the fixable issues go
/// away, leaving everything else byte-for-byte intact.
///
/// Strategy per rule (conservative on purpose - a wrong automatic
/// change on a live device is worse than a reported problem):
/// - shutdown-with-ip:      "shutdown" becomes "no shutdown"
/// - duplicate-ip:          later address line is commented out
/// - duplicate-vlan:        later vlan block line is commented out
/// - acl-shadowed-entry:    unreachable entry is commented out
/// - missing-description:   placeholder description inserted
/// - missing-hostname:      placeholder hostname prepended
/// - vlan-interface-undefined: missing "vlan <id>" appended
/// Everything else (unreachable/looping next hop, undefined ACL,
/// network address, malformed IP, unbound ACL, and invalid-mask:
/// the correct mask comes from the addressing plan, which a
/// single config does not contain, so guessing one - say /24 -
/// would silently renumber the subnet) needs a human decision, so
/// it is left untouched and listed in a trailing comment block.
/// Commented-out lines keep their original text after "! " so the
/// change is easy to review and revert. fix_config is idempotent:
/// fixing an already-fixed config returns it unchanged.

///|
pub fn fix_config(text : String) -> String {
  fix_config_with(text, empty_rule_config())
}

///|
/// As fix_config, under a per-rule configuration: a disabled rule
/// is neither repaired nor listed as unresolved (the operator has
/// explicitly accepted it), and --only limits repairs to the
/// named rules.
pub fn fix_config_with(text : String, rule_cfg : RuleConfig) -> String {
  let cfg = parse_config(text)
  let issues = apply_rule_config(check_config(cfg), rule_cfg)
  let lines : Array[String] = []
  for raw in text.split("\n") {
    lines.push(raw.to_owned())
  }
  // Drop the empty tail produced by a trailing newline; it is
  // re-added at the end.
  if lines.length() > 0 && lines[lines.length() - 1] == "" {
    lines.pop() |> ignore
  }
  let replace_at : Array[Int] = []
  let replace_with : Array[String] = []
  let insert_after : Array[Int] = []
  let insert_text : Array[String] = []
  let mut prepend = ""
  let appends : Array[String] = []
  let unresolved : Array[Issue] = []
  for issue in issues {
    match issue.rule {
      "shutdown-with-ip" =>
        for iface in cfg.interfaces {
          if iface.ip_line == issue.line && iface.shutdown_line > 0 {
            replace_at.push(iface.shutdown_line)
            replace_with.push(" no shutdown")
          }
        }
      "duplicate-ip" | "duplicate-vlan" | "acl-shadowed-entry" => {
        replace_at.push(issue.line)
        replace_with.push(
          "! CfgDoctor: disabled (" + issue.rule + "): " +
          lines[issue.line - 1].trim().to_owned(),
        )
      }
      "missing-description" => {
        insert_after.push(issue.line)
        insert_text.push(" description TODO: describe this link")
      }
      "missing-hostname" =>
        prepend = "hostname Router\n! CfgDoctor: placeholder hostname, rename me\n"
      "vlan-interface-undefined" =>
        for iface in cfg.interfaces {
          if iface.line == issue.line {
            appends.push(
              "vlan " + vlan_interface_id(iface.name).to_string() +
              " ! CfgDoctor: added missing definition",
            )
          }
        }
      _ => unresolved.push(issue)
    }
  }
  let mut out = prepend
  for i = 0; i < lines.length(); i = i + 1 {
    let line_no = i + 1
    let mut rendered = lines[i]
    for j = 0; j < replace_at.length(); j = j + 1 {
      if replace_at[j] == line_no {
        rendered = replace_with[j]
      }
    }
    out = out + rendered + "\n"
    for j = 0; j < insert_after.length(); j = j + 1 {
      if insert_after[j] == line_no {
        out = out + insert_text[j] + "\n"
      }
    }
  }
  for extra in appends {
    out = out + extra + "\n"
  }
  if unresolved.length() > 0 && !text.contains("! CfgDoctor: unresolved") {
    out = out + "!\n! CfgDoctor: unresolved, needs a human decision:\n"
    for issue in unresolved {
      out = out +
        "!   [line " + issue.line.to_string() + "] " + issue.rule +
        ": " + issue.message + "\n"
    }
  }
  out
}
