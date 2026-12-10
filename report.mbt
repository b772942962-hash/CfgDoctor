///|
/// Human-readable report: one block per issue, sorted as found,
/// with the line number first so it lines up with an editor gutter.

///|
pub fn render_text(issues : Array[Issue]) -> String {
  if issues.length() == 0 {
    return "CfgDoctor: no issues found.\n"
  }
  let mut out = "CfgDoctor found \{issues.length()} issue(s):\n"
  for issue in issues {
    out = out +
      "\n[line \{issue.line}] \{issue.severity} (\{issue.rule}): \{issue.message}\n" +
      "  fix: \{indent_fix(issue.fix)}\n"
  }
  out
}

///|
fn indent_fix(fix : String) -> String {
  let mut out = ""
  let mut first = true
  for line in fix.split("\n") {
    if first {
      out = line.to_owned()
      first = false
    } else {
      out = out + "\n       " + line.to_owned()
    }
  }
  out
}

///|
/// Convenience entry point: config text in, text report out.
pub fn diagnose_text(text : String) -> String {
  render_text(check_config(parse_config(text)))
}
