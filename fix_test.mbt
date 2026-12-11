fn rule_names(text : String) -> Array[String] {
  let names : Array[String] = []
  for issue in @CfgDoctor.check_config(@CfgDoctor.parse_config(text)) {
    names.push(issue.rule)
  }
  names
}

test "fix repairs shutdown, duplicate ip, shadowed acl and duplicate vlan" {
  let broken =
    "hostname R1\n" +
    "interface Gi0/0\n ip address 192.168.1.1 255.255.255.0\n shutdown\n" +
    "interface Gi0/1\n description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    "access-list EDGE deny ip any any\n" +
    "access-list EDGE permit tcp any any eq 443\n" +
    "vlan 10\nvlan 10\n"
  let fixed = @CfgDoctor.fix_config(broken)
  let names = rule_names(fixed)
  assert_false(names.contains("shutdown-with-ip"))
  assert_false(names.contains("duplicate-ip"))
  assert_false(names.contains("acl-shadowed-entry"))
  assert_false(names.contains("duplicate-vlan"))
  assert_false(names.contains("missing-description"))
  // original lines are preserved as comments for review
  assert_true(fixed.contains("! CfgDoctor: disabled (duplicate-ip)"))
  assert_true(fixed.contains("no shutdown"))
}

test "fix is idempotent and leaves clean configs untouched" {
  let broken =
    "interface Gi0/0\n ip address 10.0.0.1 255.255.0.255\n shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n"
  let once = @CfgDoctor.fix_config(broken)
  assert_eq(@CfgDoctor.fix_config(once), once)
  assert_true(once.contains("hostname Router"))
  // invalid-mask is NOT auto-repaired: no mask is guessed, the
  // original line stays and the issue is listed as unresolved
  assert_true(once.contains("ip address 10.0.0.1 255.255.0.255"))
  assert_true(once.contains("invalid-mask"))
  // unreachable next hop needs a human: kept, and listed as unresolved
  assert_true(once.contains("ip route 0.0.0.0 0.0.0.0 10.9.9.1"))
  assert_true(once.contains("! CfgDoctor: unresolved"))
  let clean =
    "hostname R1\ninterface Gi0/0\n description uplink\n" +
    " ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
  assert_eq(@CfgDoctor.fix_config(clean), clean)
}
