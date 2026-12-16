///|
fn sample_issues() -> Array[@CfgDoctor.Issue] {
  @CfgDoctor.check_config(
    @CfgDoctor.parse_config(
      "interface GigabitEthernet0/0\n" +
      " ip address 192.168.1.1 255.255.255.0\n shutdown\n" +
      "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n",
    ),
  )
}

///|
test "rule config: catalog covers every emitted rule, bogus rejected" {
  assert_eq(@CfgDoctor.all_rule_names().length(), 35)
  for name in @CfgDoctor.all_rule_names() {
    assert_true(@CfgDoctor.is_known_rule(name))
    let (_, err) = @CfgDoctor.parse_rule_config([name], [], [])
    assert_eq(err, "")
  }
  assert_false(@CfgDoctor.is_known_rule("shutdown-with-ips"))
  // A typo must fail loudly, not silently weaken the gate.
  let (_, err) = @CfgDoctor.parse_rule_config(["missing-descriptoin"], [], [])
  assert_true(err.contains("unknown rule"))
  let (_, err2) = @CfgDoctor.parse_rule_config([], [], ["bogus=error"])
  assert_true(err2.contains("unknown rule"))
  let (_, err3) = @CfgDoctor.parse_rule_config([], ["bogus"], [])
  assert_true(err3.contains("unknown rule"))
}

///|
test "rule config: disable and only filter issues" {
  let issues = sample_issues()
  assert_true(issues.length() >= 3)
  let (cfg, err) = @CfgDoctor.parse_rule_config(
    ["shutdown-with-ip,route-nexthop-unreachable"],
    [],
    [],
  )
  assert_eq(err, "")
  let kept = @CfgDoctor.apply_rule_config(issues, cfg)
  for issue in kept {
    assert_true(issue.rule != "shutdown-with-ip")
    assert_true(issue.rule != "route-nexthop-unreachable")
  }
  assert_true(kept.length() < issues.length())
  let (only_cfg, _) = @CfgDoctor.parse_rule_config([], ["missing-hostname"], [])
  let only_kept = @CfgDoctor.apply_rule_config(issues, only_cfg)
  assert_eq(only_kept.length(), 1)
  assert_eq(only_kept[0].rule, "missing-hostname")
}

///|
test "rule config: severity override changes exit code and obligations" {
  let issues = sample_issues()
  assert_eq(@CfgDoctor.exit_code_for(issues), 1)
  // Demote both errors to warnings: gate passes, obligations advisory.
  let (cfg, err) = @CfgDoctor.parse_rule_config([], [], [
    "shutdown-with-ip=warning", "route-nexthop-unreachable=warning",
  ])
  assert_eq(err, "")
  let demoted = @CfgDoctor.apply_rule_config(issues, cfg)
  assert_eq(@CfgDoctor.exit_code_for(demoted), 0)
  for obligation in @CfgDoctor.open_obligations(demoted) {
    assert_false(obligation.blocking)
  }
  // Promote a warning to error: gate fails on it alone.
  let (promote, _) = @CfgDoctor.parse_rule_config([], ["missing-hostname"], [
    "missing-hostname=error",
  ])
  let promoted = @CfgDoctor.apply_rule_config(issues, promote)
  assert_eq(promoted.length(), 1)
  assert_eq(promoted[0].severity, "error")
  assert_eq(@CfgDoctor.exit_code_for(promoted), 1)
  // =off is exactly disable.
  let (off_cfg, _) = @CfgDoctor.parse_rule_config([], [], [
    "shutdown-with-ip=off",
  ])
  assert_false(@CfgDoctor.rule_enabled(off_cfg, "shutdown-with-ip"))
}

///|
test "rule config: conflicting specifications are usage errors" {
  let (_, e1) = @CfgDoctor.parse_rule_config(
    ["missing-hostname"],
    ["missing-hostname"],
    [],
  )
  assert_true(e1.contains("both --only and --disable"))
  let (_, e2) = @CfgDoctor.parse_rule_config([], [], [
    "missing-hostname=error", "missing-hostname=warning",
  ])
  assert_true(e2.contains("conflicting --severity"))
  let (_, e3) = @CfgDoctor.parse_rule_config([], [], ["missing-hostname=fatal"])
  assert_true(e3.contains("must be error, warning or off"))
  let (_, e4) = @CfgDoctor.parse_rule_config([], [], ["missing-hostname"])
  assert_true(e4.contains("--severity needs"))
  let (_, e5) = @CfgDoctor.parse_rule_config([""], [], [])
  assert_true(e5 != "")
  // Repeating the same override is fine (idempotent flags).
  let (_, e6) = @CfgDoctor.parse_rule_config([], [], [
    "missing-hostname=error", "missing-hostname=error",
  ])
  assert_eq(e6, "")
}

///|
test "rule config: CLI parsing, = form, reach rejection" {
  let opts = @CfgDoctor.parse_args([
    "--disable", "missing-description,acl-unbound", "--severity=missing-hostname=error",
    "router.cfg",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.disable_specs.length(), 1)
  assert_eq(opts.severity_specs.length(), 1)
  assert_true(
    @CfgDoctor.parse_args(["--disable", "bogus-rule", "router.cfg"]).error != "",
  )
  assert_true(@CfgDoctor.parse_args(["--disable"]).error != "")
  // reach does not run rules; accepting the flag would be a no-op lie.
  assert_true(
    @CfgDoctor.parse_args([
      "reach", "a.cfg", "--from", "192.168.1.1", "--to", "8.8.8.8", "--disable",
      "missing-hostname",
    ]).error !=
    "",
  )
}

///|
test "rule config: --fix respects disabled rules" {
  let text = "interface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n shutdown\n"
  let (cfg, _) = @CfgDoctor.parse_rule_config(["shutdown-with-ip"], [], [])
  let fixed = @CfgDoctor.fix_config_with(text, cfg)
  // Accepted risk: not repaired, not listed unresolved.
  assert_true(fixed.contains("\n shutdown\n"))
  assert_false(fixed.contains("shutdown-with-ip"))
  // Default gate still repairs it.
  assert_true(@CfgDoctor.fix_config(text).contains("no shutdown"))
}

///|
test "rule config: agent document records the gate it ran under" {
  let issues = sample_issues()
  let (cfg, _) = @CfgDoctor.parse_rule_config(
    ["route-nexthop-unreachable"],
    [],
    ["missing-hostname=error"],
  )
  let json = @CfgDoctor.render_agent_json_with_config(
    @CfgDoctor.apply_rule_config(issues, cfg),
    "router.cfg",
    cfg,
  )
  assert_true(json.contains("\"rule_config\""))
  assert_true(json.contains("\"disabled\": [\"route-nexthop-unreachable\"]"))
  assert_true(json.contains("\"missing-hostname\": \"error\""))
  // Verify/fix commands reproduce the same gate.
  assert_true(
    json.contains(
      "cfgdoctor --agent --disable route-nexthop-unreachable " +
      "--severity missing-hostname=error router.cfg",
    ),
  )
  assert_true(
    json.contains(
      "cfgdoctor --fix --disable route-nexthop-unreachable " +
      "--severity missing-hostname=error router.cfg",
    ),
  )
  // The disabled error produces no obligation.
  assert_false(json.contains("\"rule\": \"route-nexthop-unreachable\""))
}

///|
test "rule config: diff regression respects severity and disable" {
  let old_cfg = @CfgDoctor.parse_config(
    "hostname R1\ninterface GigabitEthernet0/0\n description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
  )
  // New config only adds a missing-description warning.
  let new_cfg = @CfgDoctor.parse_config(
    "hostname R1\ninterface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
  )
  let plain = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])
  assert_eq(plain.regressions, 0)
  // Promoting that warning makes the same change a regression.
  let (promote, _) = @CfgDoctor.parse_rule_config([], [], [
    "missing-description=error",
  ])
  let gated = @CfgDoctor.diff_configs_with(old_cfg, new_cfg, [], promote)
  assert_eq(gated.regressions, 1)
  assert_eq(@CfgDoctor.diff_exit_code(gated), 1)
  // Disabling it removes the introduced issue entirely.
  let (disable, _) = @CfgDoctor.parse_rule_config(["missing-description"], [], [])
  let muted = @CfgDoctor.diff_configs_with(old_cfg, new_cfg, [], disable)
  assert_eq(muted.introduced.length(), 0)
  assert_eq(muted.regressions, 0)
}
