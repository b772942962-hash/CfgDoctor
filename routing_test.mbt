let routing_sample : String =
  "hostname R1\n" +
  "interface GigabitEthernet0/0\n" +
  " description LAN\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  " no shutdown\n" +
  "interface GigabitEthernet0/1\n" +
  " description WAN\n" +
  " ip address 203.0.113.2 255.255.255.252\n" +
  " no shutdown\n" +
  "interface GigabitEthernet0/2\n" +
  " description down link\n" +
  " ip address 10.99.0.1 255.255.255.0\n" +
  " shutdown\n" +
  "ip route 10.0.0.0 255.0.0.0 203.0.113.1\n" +
  "ip route 10.1.0.0 255.255.0.0 192.168.1.254\n" +
  "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"

test "routing table: connected up interfaces plus static routes" {
  let table = @CfgDoctor.build_routing_table(
    @CfgDoctor.parse_config(routing_sample),
  )
  // 2 connected (shutdown interface installs nothing) + 3 static
  assert_eq(table.length(), 5)
}

test "lookup: longest prefix wins over default and less-specific" {
  let table = @CfgDoctor.build_routing_table(
    @CfgDoctor.parse_config(routing_sample),
  )
  let specific = @CfgDoctor.lookup_route(
    table,
    @CfgDoctor.parse_ipv4("10.1.2.3"),
  )
  assert_true(specific is Some({ nexthop: "192.168.1.254", prefix: 16, .. }))
  let general = @CfgDoctor.lookup_route(
    table,
    @CfgDoctor.parse_ipv4("10.9.2.3"),
  )
  assert_true(general is Some({ nexthop: "203.0.113.1", prefix: 8, .. }))
  let fallback = @CfgDoctor.lookup_route(
    table,
    @CfgDoctor.parse_ipv4("198.51.100.7"),
  )
  assert_true(fallback is Some({ prefix: 0, .. }))
}

test "lookup: connected beats static on equal prefix, shutdown is absent" {
  let table = @CfgDoctor.build_routing_table(
    @CfgDoctor.parse_config(
      routing_sample + "ip route 192.168.1.0 255.255.255.0 203.0.113.1\n",
    ),
  )
  let lan = @CfgDoctor.lookup_route(
    table,
    @CfgDoctor.parse_ipv4("192.168.1.50"),
  )
  assert_true(
    lan is Some({ kind: "connected", interface: "GigabitEthernet0/0", .. }),
  )
  // 10.99.0.0/24 is only on the shutdown interface: the /8 static
  // catches it, proving no connected route was installed.
  let down = @CfgDoctor.lookup_route(
    table,
    @CfgDoctor.parse_ipv4("10.99.0.5"),
  )
  assert_true(down is Some({ kind: "static", prefix: 8, .. }))
}

test "lookup: no route returns None, format_ipv4 round-trips" {
  let table = @CfgDoctor.build_routing_table(
    @CfgDoctor.parse_config(
      "hostname R1\ninterface GigabitEthernet0/0\n" +
      " ip address 192.168.1.1 255.255.255.0\n no shutdown\n",
    ),
  )
  assert_true(
    @CfgDoctor.lookup_route(table, @CfgDoctor.parse_ipv4("8.8.8.8")) is None,
  )
  assert_eq(
    @CfgDoctor.format_ipv4(@CfgDoctor.parse_ipv4("203.0.113.2")),
    "203.0.113.2",
  )
}
