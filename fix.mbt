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
  // Line-indexed edit tables (index = line number, "" = no edit):
  // scanning a list of edits for every line is O(lines * edits),
  // which made --fix on a 20k-line generated config take seconds.
  let replace_with : Array[String] = []
  let insert_text : Array[String] = []
  for i = 0; i <= lines.length(); i = i + 1 {
    replace_with.push("")
    insert_text.push("")
  }
  let mut prepend = ""
  let appends : Array[String] = []
  let unresolved : Array[Issue] = []
  for issue in issues {
    match issue.rule {
      "shutdown-with-ip" =>
        for iface in cfg.interfaces {
          if iface.ip_line == issue.line && iface.shutdown_line > 0 &&
            iface.shutdown_line <= lines.length() {
            replace_with[iface.shutdown_line] = " no shutdown"
          }
        }
      "duplicate-ip" | "duplicate-vlan" | "acl-shadowed-entry" =>
        if issue.line >= 1 && issue.line <= lines.length() {
          replace_with[issue.line] =
            "! CfgDoctor: disabled (" + issue.rule + "): " +
            lines[issue.line - 1].trim().to_owned()
        }
      "missing-description" =>
        if issue.line >= 1 && issue.line <= lines.length() {
          insert_text[issue.line] = " description TODO: describe this link"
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
  // StringBuilder, not concatenation in a loop: --fix on a large
  // config must stay linear in the input size.
  let out = StringBuilder()
  out.write_string(prepend)
  for i = 0; i < lines.length(); i = i + 1 {
    let line_no = i + 1
    let rendered = if replace_with[line_no] != "" {
      replace_with[line_no]
    } else {
      lines[i]
    }
    out.write_string(rendered + "\n")
    if insert_text[line_no] != "" {
      out.write_string(insert_text[line_no] + "\n")
    }
  }
  for extra in appends {
    out.write_string(extra + "\n")
  }
  if unresolved.length() > 0 && !text.contains("! CfgDoctor: unresolved") {
    out.write_string("!\n! CfgDoctor: unresolved, needs a human decision:\n")
    for issue in unresolved {
      out.write_string(
        "!   [line " + issue.line.to_string() + "] " + issue.rule +
        ": " + issue.message + "\n",
      )
    }
  }
  out.to_string()
}
