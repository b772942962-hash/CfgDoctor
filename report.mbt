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

///|
/// Machine-readable report for editors, CI and LLM/agent tooling:
/// a JSON array of {rule, severity, line, message, fix} objects.
pub fn render_json(issues : Array[Issue]) -> String {
  let mut out = "["
  let mut first = true
  for issue in issues {
    if !first {
      out = out + ","
    }
    first = false
    out = out +
      "\n  {\"rule\": \"" + json_escape(issue.rule) +
      "\", \"severity\": \"" + json_escape(issue.severity) +
      "\", \"line\": " + issue.line.to_string() +
      ", \"message\": \"" + json_escape(issue.message) +
      "\", \"fix\": \"" + json_escape(issue.fix) + "\"}"
  }
  if issues.length() > 0 {
    out = out + "\n"
  }
  out + "]\n"
}

///|
/// Convenience entry point: config text in, JSON report out.
pub fn diagnose_json(text : String) -> String {
  render_json(check_config(parse_config(text)))
}

///|
/// Process exit code for a set of issues, for CI integration:
/// 1 when any error-severity issue is present, 0 otherwise
/// (warnings alone do not fail the build). The CLI additionally
/// uses 2 for usage errors and unreadable input files.
pub fn exit_code_for(issues : Array[Issue]) -> Int {
  for issue in issues {
    if issue.severity == "error" {
      return 1
    }
  }
  0
}
