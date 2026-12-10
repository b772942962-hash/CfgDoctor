let reach_sample : String =
  "hostname R1\n" +
  "interface GigabitEthernet0/0\n" +
  " description LAN\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  " ip access-group LAN-IN in\n" +
  " no shutdown\n" +
  "interface GigabitEthernet0/1\n" +
  " description WAN\n" +
  " ip address 203.0.113.2 255.255.255.252\n" +
  " ip access-group WAN-OUT out\n" +
  " no shutdown\n" +
  "access-list LAN-IN permit ip 192.168.1.0 0.0.0.255 any\n" +
  "access-list LAN-IN deny ip any any\n" +
  "access-list WAN-OUT deny ip any host 198.51.100.66\n" +
  "access-list WAN-OUT permit tcp any any eq 443\n" +
  "access-list WAN-OUT permit ip any any\n" +
  "ip route 10.20.0.0 255.255.0.0 203.0.113.1\n" +
  "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"

test "reach: LAN host to internet via default route is reachable" {
  let cfg = @CfgDoctor.parse_config(reach_sample)
  let result = @CfgDoctor.simulate_reach(
    cfg,
    "192.168.1.50",
    "198.51.100.10",
    "tcp",
    443,
  )
  assert_eq(result.verdict, "reachable")
  assert_eq(result.egress_interface, "GigabitEthernet0/1")
  assert_eq(result.nexthop, "203.0.113.1")
}

test "reach: egress ACL deny blocks a specific host" {
  let cfg = @CfgDoctor.parse_config(reach_sample)
  let result = @CfgDoctor.simulate_reach(
    cfg,
    "192.168.1.50",
    "198.51.100.66",
    "tcp",
    443,
  )
  assert_eq(result.verdict, "blocked-by-acl")
}

test "reach: directly connected destination needs no next hop" {
  let cfg = @CfgDoctor.parse_config(reach_sample)
  let result = @CfgDoctor.simulate_reach(
    cfg,
    "192.168.1.50",
    "192.168.1.60",
    "ip",
    -1,
  )
  assert_eq(result.verdict, "reachable")
  assert_eq(result.egress_interface, "GigabitEthernet0/0")
  assert_eq(result.nexthop, "")
}

test "reach: no default route means no-route verdict" {
  let cfg = @CfgDoctor.parse_config(
    "hostname R1\ninterface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
  )
  let result = @CfgDoctor.simulate_reach(
    cfg,
    "192.168.1.50",
    "8.8.8.8",
    "ip",
    -1,
  )
  assert_eq(result.verdict, "no-route")
}

test "reach: unresolvable static next hop is no-route, not reachable" {
  let cfg = @CfgDoctor.parse_config(
    "hostname R1\ninterface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n",
  )
  let result = @CfgDoctor.simulate_reach(
    cfg,
    "192.168.1.50",
    "8.8.8.8",
    "ip",
    -1,
  )
  assert_eq(result.verdict, "no-route")
}

test "acl eval: first match wins, implicit deny at the end" {
  let cfg = @CfgDoctor.parse_config(reach_sample)
  let src = @CfgDoctor.parse_ipv4("192.168.1.50")
  let denied = @CfgDoctor.eval_acl(
    cfg,
    "WAN-OUT",
    src,
    @CfgDoctor.parse_ipv4("198.51.100.66"),
    "tcp",
    443,
  )
  assert_eq(denied.action, "deny")
  assert_false(denied.implicit)
  // LAN-IN only permits the LAN subnet; an outside source hits the
  // explicit deny, and an undefined ACL implicitly denies.
  let outside = @CfgDoctor.eval_acl(
    cfg,
    "LAN-IN",
    @CfgDoctor.parse_ipv4("172.16.0.5"),
    @CfgDoctor.parse_ipv4("8.8.8.8"),
    "ip",
    -1,
  )
  assert_eq(outside.action, "deny")
  let undefined = @CfgDoctor.eval_acl(
    cfg,
    "NOPE",
    src,
    @CfgDoctor.parse_ipv4("8.8.8.8"),
    "ip",
    -1,
  )
  assert_eq(undefined.action, "deny")
  assert_true(undefined.implicit)
}
