test "agent diagnosis: schema, summary counts and verify command" {
  let issues = @CfgDoctor.check_config(
    @CfgDoctor.parse_config(
      "interface GigabitEthernet0/0\n" +
      " ip address 192.168.1.1 255.255.255.0\n shutdown\n" +
      "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n",
    ),
  )
  let json = @CfgDoctor.render_agent_json(issues, "router.cfg")
  assert_true(json.contains("\"schema\": \"cfgdoctor.agent/v1\""))
  assert_true(json.contains("\"file\": \"router.cfg\""))
  assert_true(json.contains("\"verify_command\": \"cfgdoctor --agent router.cfg\""))
  assert_true(json.contains("\"auto_repair_command\": \"cfgdoctor --fix router.cfg\""))
  // shutdown-with-ip is auto-fixable; unreachable next hop is not.
  assert_true(@CfgDoctor.is_auto_fixable("shutdown-with-ip"))
  assert_false(@CfgDoctor.is_auto_fixable("route-nexthop-unreachable"))
  // invalid-mask needs the addressing plan; never auto-guessed
  assert_false(@CfgDoctor.is_auto_fixable("invalid-mask"))
  assert_true(json.contains("\"auto_fixable\": true"))
  assert_true(json.contains("\"auto_fixable\": false"))
}

test "agent diagnosis: clean config reports zero errors" {
  let issues = @CfgDoctor.check_config(
    @CfgDoctor.parse_config(
      "hostname R1\ninterface GigabitEthernet0/0\n description LAN\n" +
      " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
    ),
  )
  let json = @CfgDoctor.render_agent_json(issues, "clean.cfg")
  assert_true(json.contains("\"errors\": 0"))
  assert_true(json.contains("\"issues\": []"))
}

test "agent obligations: open list with discharge path and required input" {
  let issues = @CfgDoctor.check_config(
    @CfgDoctor.parse_config(
      "hostname R1\ninterface GigabitEthernet0/0\n description LAN\n" +
      " ip address 192.168.1.1 255.255.255.1\n no shutdown\n" +
      "interface GigabitEthernet0/1\n description WAN\n" +
      " ip address 10.0.0.1 255.255.255.0\n shutdown\n",
    ),
  )
  let obligations = @CfgDoctor.open_obligations(issues)
  assert_true(obligations.length() >= 2)
  let json = @CfgDoctor.render_agent_json(issues, "router.cfg")
  assert_true(json.contains("\"obligations\": ["))
  assert_true(json.contains("\"status\": \"open\""))
  assert_true(json.contains("\"obligations_blocking\":"))
  // invalid-mask is a decision needing the addressing plan, never guessed
  assert_true(json.contains("\"rule\": \"invalid-mask\""))
  assert_true(json.contains("the addressing plan for this subnet"))
  assert_true(json.contains("\"discharge_via\": \"decision\""))
  // shutdown-with-ip can be discharged by --fix
  assert_true(json.contains("\"discharge_via\": \"auto_repair\""))
  assert_true(json.contains("closure_rule"))
}

test "agent obligations: clean config has none open" {
  let issues = @CfgDoctor.check_config(
    @CfgDoctor.parse_config(
      "hostname R1\ninterface GigabitEthernet0/0\n description LAN\n" +
      " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
    ),
  )
  assert_eq(@CfgDoctor.open_obligations(issues).length(), 0)
  let json = @CfgDoctor.render_agent_json(issues, "clean.cfg")
  assert_true(json.contains("\"obligations\": []"))
  assert_true(json.contains("\"obligations_open\": 0"))
  assert_true(json.contains("\"obligations_blocking\": 0"))
}
