test "full clean config produces zero issues" {
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description uplink\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " ip access-group EDGE in\n" +
    " no shutdown\n" +
    "access-list EDGE permit tcp any any eq 443\n" +
    "access-list EDGE deny ip any any\n" +
    "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n" +
    "vlan 10\n",
  ))
  assert_eq(issues.length(), 0)
}

test "malformed address is reported as invalid-ip" {
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(
    "hostname R1\ninterface Gi0/0\n description x\n ip address 999.1.1.1 255.255.255.0\n",
  ))
  assert_eq(issues.length(), 1)
  assert_eq(issues[0].rule, "invalid-ip")
}

test "text helpers tokenize and escape" {
  assert_eq(@CfgDoctor.tokenize("  ip   route  0.0.0.0 ").length(), 3)
  assert_eq(@CfgDoctor.parse_uint("443"), 443)
  assert_eq(@CfgDoctor.parse_uint("44a"), -1)
  assert_eq(@CfgDoctor.json_escape("a\"b\\c"), "a\\\"b\\\\c")
}
