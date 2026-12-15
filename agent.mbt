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
  rule == "duplicate-vlan" ||
  rule == "acl-shadowed-entry" || rule == "missing-description" ||
  rule == "missing-hostname" || rule == "vlan-interface-undefined"
}

///|
/// One open obligation: a condition that must be cleared before an
/// agent may claim the repair is done. Issues say what is wrong;
/// obligations say what closing the loop requires — how the item can
/// be discharged (`auto_repair` via `--fix`, or a `decision` the
/// model/human must make) and what information outside this single
/// config the decision needs, if any. An obligation closes only when
/// a fresh `--agent` run no longer reports the issue; the agent
/// cannot close it by assertion.
pub struct Obligation {
  id : String
  rule : String
  severity : String
  line : Int
  blocking : Bool
  requirement : String
  discharge_via : String // "auto_repair" or "decision"
  requires : String
}

///|
/// External information a decision needs, per rule. Rules not listed
/// can be decided from the config text alone. This mirrors the
/// README Assumptions section: where the config does not contain
/// the deciding information, the obligation names it instead of
/// letting the agent guess.
pub fn obligation_requires(rule : String) -> String {
  if rule == "invalid-mask" || rule == "ip-is-network-address" {
    "the addressing plan for this subnet"
  } else if rule == "route-nexthop-unreachable" ||
    rule == "route-nexthop-loop" {
    "topology / dynamic-routing state beyond this single config"
  } else if rule == "bgp-neighbor-no-remote-as" ||
    rule == "bgp-invalid-local-as" || rule == "bgp-neighbor-is-local" ||
    rule == "bgp-neighbor-unreachable" ||
    rule == "bgp-ebgp-not-connected" {
    "the intended AS numbering / peering plan"
  } else if rule == "ospf-missing-router-id" ||
    rule == "ospf-duplicate-router-id" ||
    rule == "ospf-invalid-router-id" {
    "a unique router-id allocation for this device"
  } else if rule == "acl-undefined-reference" || rule == "acl-unbound" {
    "the intended ACL policy (define it, bind it, or remove the reference)"
  } else {
    "a config edit; no external information"
  }
}

///|
/// Derive the open-obligation list from the current issues, in
/// issue order. Error-severity obligations block completion;
/// warnings are advisory and do not.
pub fn open_obligations(issues : Array[Issue]) -> Array[Obligation] {
  let out : Array[Obligation] = []
  let mut n = 0
  for issue in issues {
    n = n + 1
    let auto = is_auto_fixable(issue.rule)
    out.push({
      id: "obl-" + n.to_string(),
      rule: issue.rule,
      severity: issue.severity,
      line: issue.line,
      blocking: issue.severity == "error",
      requirement: "clear " + issue.rule + " at line " +
        issue.line.to_string() + ": " + issue.fix,
      discharge_via: if auto { "auto_repair" } else { "decision" },
      requires: if auto {
        "none: --fix can discharge this obligation"
      } else {
        obligation_requires(issue.rule)
      },
    })
  }
  out
}

///|
/// Render the agent diagnosis document for one config file.
/// `file` is the path as given on the command line ("" for the
/// built-in sample); the verify command is built from it.
pub fn render_agent_json(issues : Array[Issue], file : String) -> String {
  render_agent_json_with_config(issues, file, empty_rule_config())
}

///|
/// As render_agent_json, but under a per-rule configuration. The
/// issues passed in must already have the configuration applied;
/// the document records the gate it was produced under and the
/// verify/fix commands reproduce it, so obligations cannot be
/// closed by quietly re-running under a relaxed gate (or claimed
/// closed under the default gate when they were not).
pub fn render_agent_json_with_config(
  issues : Array[Issue],
  file : String,
  rule_cfg : RuleConfig,
) -> String {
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
  let flags = rule_config_flags(rule_cfg)
  let verify = if file == "" {
    "cfgdoctor --agent" + flags
  } else {
    "cfgdoctor --agent" + flags + " " + file
  }
  let fix_command = if file == "" {
    "cfgdoctor --fix" + flags
  } else {
    "cfgdoctor --fix" + flags + " " + file
  }
  let obligations = open_obligations(issues)
  let mut blocking = 0
  for obligation in obligations {
    if obligation.blocking {
      blocking = blocking + 1
    }
  }
  let out = StringBuilder()
  out.write_string("{\n")
  out.write_string("  \"schema\": \"cfgdoctor.agent/v1\",\n")
  out.write_string("  \"tool\": \"CfgDoctor\",\n")
  out.write_string("  \"file\": \"" + json_escape(file) + "\",\n")
  out.write_string("  \"rule_config\": {\"flags\": \"" + json_escape(flags.trim().to_owned()) + "\", \"disabled\": " + json_string_array(rule_cfg.disabled) + ", \"only\": " + json_string_array(rule_cfg.only) + ", \"severity_overrides\": {" + severity_overrides_json(rule_cfg) + "}},\n")
  out.write_string("  \"summary\": {\"issues\": " + issues.length().to_string() + ", \"errors\": " + errors.to_string() + ", \"warnings\": " + warnings.to_string() + ", \"auto_fixable\": " + auto_fixable.to_string() + ", \"needs_decision\": " + (issues.length() - auto_fixable).to_string() + ", \"obligations_open\": " + obligations.length().to_string() + ", \"obligations_blocking\": " + blocking.to_string() + "},\n")
  out.write_string("  \"issues\": [")
  let mut first = true
  for issue in issues {
    if !first {
      out.write_string(",")
    }
    first = false
    out.write_string("\n    {\"rule\": \"" + json_escape(issue.rule) + "\", \"severity\": \"" + json_escape(issue.severity) + "\", \"line\": " + issue.line.to_string() + ", \"message\": \"" + json_escape(issue.message) + "\", \"fix\": \"" + json_escape(issue.fix) + "\", \"auto_fixable\": " + (if is_auto_fixable(issue.rule) { "true" } else { "false" }) + "}")
  }
  if issues.length() > 0 {
    out.write_string("\n  ")
  }
  out.write_string("],\n")
  out.write_string("  \"obligations\": [")
  let mut first_obl = true
  for obligation in obligations {
    if !first_obl {
      out.write_string(",")
    }
    first_obl = false
    out.write_string("\n    {\"id\": \"" + json_escape(obligation.id) + "\", \"rule\": \"" + json_escape(obligation.rule) + "\", \"severity\": \"" + json_escape(obligation.severity) + "\", \"line\": " + obligation.line.to_string() + ", \"status\": \"open\", \"blocking\": " + (if obligation.blocking { "true" } else { "false" }) + ", \"requirement\": \"" + json_escape(obligation.requirement) + "\", \"discharge_via\": \"" + json_escape(obligation.discharge_via) + "\", \"requires\": \"" + json_escape(obligation.requires) + "\"}")
  }
  if obligations.length() > 0 {
    out.write_string("\n  ")
  }
  out.write_string("],\n")
  out.write_string("  \"next_actions\": {\n" + "    \"auto_repair_command\": \"" + json_escape(fix_command) + "\",\n" + "    \"verify_command\": \"" + json_escape(verify) + "\",\n" + "    \"done_when\": \"summary.errors == 0 (equivalently summary.obligations_blocking == 0)\",\n" + "    \"closure_rule\": \"an obligation closes only when a fresh --agent run no longer reports its issue; advisory (warning) obligations do not block completion\"\n" + "  }\n")
  out.write_string("}\n")
  out.to_string()
}

///|
fn json_string_array(names : Array[String]) -> String {
  let mut out = "["
  let mut first = true
  for name in names {
    if !first {
      out = out + ", "
    }
    first = false
    out = out + "\"" + json_escape(name) + "\""
  }
  out + "]"
}

///|
fn severity_overrides_json(cfg : RuleConfig) -> String {
  let mut out = ""
  for i = 0; i < cfg.override_rules.length(); i = i + 1 {
    if out != "" {
      out = out + ", "
    }
    out = out +
      "\"" + json_escape(cfg.override_rules[i]) + "\": \"" +
      json_escape(cfg.override_severities[i]) + "\""
  }
  out
}
