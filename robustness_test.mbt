///|
/// Robustness: malformed, generated and hostile-shaped input must
/// produce diagnostics (or none), never a crash, a hang or a
/// quadratic blow-up. These tests are deterministic (fixed-seed
/// LCG), so a failure reproduces exactly.

///|
fn count_rule(issues : Array[@CfgDoctor.Issue], rule : String) -> Int {
  let mut n = 0
  for issue in issues {
    if issue.rule == rule {
      n = n + 1
    }
  }
  n
}

///|
test "robustness: duplicate reporting is linear, not pairwise" {
  // 1000 definitions of vlan 10: one issue per extra definition.
  // Pairwise reporting emitted ~500k issues here and rendering
  // them ran out of memory.
  let mut text = "hostname R1\n"
  for i = 0; i < 1000; i = i + 1 {
    text = text + "vlan 10\n"
  }
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
  assert_eq(count_rule(issues, "duplicate-vlan"), 999)
  assert_true(@CfgDoctor.render_text(issues).length() > 0)
  assert_true(@CfgDoctor.render_json(issues).length() > 0)
  // Same for duplicate addresses and OSPF router-ids.
  let mut dup_ip = "hostname R1\n"
  for i = 0; i < 100; i = i + 1 {
    dup_ip = dup_ip +
      "interface Gi0/" + i.to_string() +
      "\n description x\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
  }
  assert_eq(
    count_rule(
      @CfgDoctor.check_config(@CfgDoctor.parse_config(dup_ip)),
      "duplicate-ip",
    ),
    99,
  )
  let mut dup_rid = "hostname R1\n"
  for i = 1; i <= 50; i = i + 1 {
    dup_rid = dup_rid +
      "router ospf " + i.to_string() + "\n router-id 1.1.1.1\n"
  }
  assert_eq(
    count_rule(
      @CfgDoctor.check_config(@CfgDoctor.parse_config(dup_rid)),
      "ospf-duplicate-router-id",
    ),
    49,
  )
}

///|
test "robustness: empty, whitespace, control chars and CRLF" {
  for text in ["", "\n\n\n", "   \t  \n", "!", "! only a comment\n"] {
    let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
    // Nothing but (at most) the missing-hostname warning.
    assert_true(issues.length() <= 1)
    assert_true(@CfgDoctor.fix_config(text).length() > 0)
  }
  let crlf = "hostname R1\r\ninterface Gi0/0\r\n description LAN\r\n" +
    " ip address 192.168.1.1 255.255.255.0\r\n no shutdown\r\n"
  assert_eq(
    @CfgDoctor.check_config(@CfgDoctor.parse_config(crlf)).length(),
    0,
  )
  // NULs and other control characters are just garbage tokens.
  let ctrl = "hostname R1\n\u{0}\u{1}\u{2} garbage \u{7f}\ninterface\nip address\n"
  let _ = @CfgDoctor.check_config(@CfgDoctor.parse_config(ctrl))
  let _ = @CfgDoctor.fix_config(ctrl)
}

///|
test "robustness: deterministic fuzz over config-shaped tokens" {
  let words = [
    "interface", "GigabitEthernet0/0", "ip", "address", "999.1.1.1",
    "255.255.255.1", "shutdown", "no", "route", "0.0.0.0",
    "access-list", "EDGE", "permit", "deny", "any", "vlan",
    "99999999999999999999", "router", "bgp", "ospf", "neighbor",
    "network", "hostname", "description", "eq", "443", "!comment",
    "", "2147483648", "-1", "area", "remote-as", "update-source",
  ]
  let mut seed = 123456789
  fn next() -> Int {
    seed = (seed * 1103515245 + 12345) % 2147483647
    if seed < 0 {
      seed = -seed
    }
    seed
  }
  for _trial = 0; _trial < 200; _trial = _trial + 1 {
    let mut text = ""
    let lines = next() % 60
    for _line = 0; _line < lines; _line = _line + 1 {
      let tokens = next() % 6
      for _tok = 0; _tok < tokens; _tok = _tok + 1 {
        text = text + words[next() % words.length()] + " "
      }
      text = text + "\n"
    }
    let cfg = @CfgDoctor.parse_config(text)
    let issues = @CfgDoctor.check_config(cfg)
    // Every pipeline stage must survive the same garbage.
    let _ = @CfgDoctor.render_text(issues)
    let _ = @CfgDoctor.render_json(issues)
    let _ = @CfgDoctor.render_agent_json(issues, "fuzz.cfg")
    let _ = @CfgDoctor.simulate_reach(cfg, "192.168.1.50", "8.8.8.8", "tcp", 443)
    let _ = @CfgDoctor.diff_configs(cfg, cfg, [])
    // --fix is idempotent even on garbage.
    let fixed_once = @CfgDoctor.fix_config(text)
    assert_eq(@CfgDoctor.fix_config(fixed_once), fixed_once)
  }
}

///|
test "robustness: very long lines and many interfaces stay linear" {
  let mut text = "hostname R1\ninterface Gi0/0\n description "
  for i = 0; i < 10000; i = i + 1 {
    text = text + "0123456789"
  }
  text = text + "\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
  assert_eq(
    @CfgDoctor.check_config(@CfgDoctor.parse_config(text)).length(),
    0,
  )
  let mut many = "hostname R1\n"
  for i = 0; i < 2000; i = i + 1 {
    many = many +
      "interface Gi0/" + i.to_string() + "\n description x\n" +
      " ip address 10." + (i / 250).to_string() + "." +
      (i % 250).to_string() + ".1 255.255.255.0\n no shutdown\n"
  }
  assert_eq(
    @CfgDoctor.check_config(@CfgDoctor.parse_config(many)).length(),
    0,
  )
  assert_true(@CfgDoctor.fix_config(many).length() >= many.length())
}
