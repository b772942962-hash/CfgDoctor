///|
/// Structured diagnosis for LLM/agent repair loops (`--agent`).
///
/// Plain `--json` is a flat issue list; an agent that has to *act* on
/// the diagnosis needs more: which issues `--fix` can repair safely
/// on its own, which need a model/human decision, and the exact
/// command to re-verify after editing. That contract is versioned
/// (`schema`) so agent prompts can rely on it.
///
/// Loop:  cfgdoctor --agent router.cfg
///        -> agent edits the config (or runs --fix for auto_fixable)
///        -> run the emitted verify_command
///        -> repeat until summary.errors == 0

///|
/// Rules `--fix` repairs conservatively without a human decision.
/// Keep in sync with fix.mbt / README's automatic-repair table.
pub fn is_auto_fixable(rule : String) -> Bool {
  rule == "shutdown-with-ip" || rule == "duplicate-ip" ||
  rule == "invalid-mask" || rule == "duplicate-vlan" ||
  rule == "acl-shadowed-entry" || rule == "missing-description" ||
  rule == "missing-hostname" || rule == "vlan-interface-undefined"
}

///|
/// Render the agent diagnosis document for one config file.
/// `file` is the path as given on the command line ("" for the
/// built-in sample); the verify command is built from it.
pub fn render_agent_json(issues : Array[Issue], file : String) -> String {
  let mut errors = 0
  let mut warnings = 0
  let mut auto_fixable = 0
  for issue in issues {
    if issue.severity == "error" {
      errors = errors + 1
    } else {
      warnings = warnings + 1
    }
    if is_auto_fixable(issue.rule) {
      auto_fixable = auto_fixable + 1
    }
  }
  let verify = if file == "" {
    "cfgdoctor --agent"
  } else {
    "cfgdoctor --agent " + file
  }
  let fix_command = if file == "" {
    "cfgdoctor --fix"
  } else {
    "cfgdoctor --fix " + file
  }
  let mut out = "{\n"
  out = out + "  \"schema\": \"cfgdoctor.agent/v1\",\n"
  out = out + "  \"tool\": \"CfgDoctor\",\n"
  out = out + "  \"file\": \"" + json_escape(file) + "\",\n"
  out = out +
    "  \"summary\": {\"issues\": " + issues.length().to_string() +
    ", \"errors\": " + errors.to_string() +
    ", \"warnings\": " + warnings.to_string() +
    ", \"auto_fixable\": " + auto_fixable.to_string() +
    ", \"needs_decision\": " +
    (issues.length() - auto_fixable).to_string() + "},\n"
  out = out + "  \"issues\": ["
  let mut first = true
  for issue in issues {
    if !first {
      out = out + ","
    }
    first = false
    out = out +
      "\n    {\"rule\": \"" + json_escape(issue.rule) +
      "\", \"severity\": \"" + json_escape(issue.severity) +
      "\", \"line\": " + issue.line.to_string() +
      ", \"message\": \"" + json_escape(issue.message) +
      "\", \"fix\": \"" + json_escape(issue.fix) +
      "\", \"auto_fixable\": " +
      (if is_auto_fixable(issue.rule) { "true" } else { "false" }) + "}"
  }
  if issues.length() > 0 {
    out = out + "\n  "
  }
  out = out + "],\n"
  out = out +
    "  \"next_actions\": {\n" +
    "    \"auto_repair_command\": \"" + json_escape(fix_command) + "\",\n" +
    "    \"verify_command\": \"" + json_escape(verify) + "\",\n" +
    "    \"done_when\": \"summary.errors == 0\"\n" +
    "  }\n"
  out + "}\n"
}
