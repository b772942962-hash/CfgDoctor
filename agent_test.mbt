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
