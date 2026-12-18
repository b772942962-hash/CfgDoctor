///|
/// Dynamic-route tests: OSPF SPF and BGP path-vector learning across
/// supplied configs, exercised through `simulate_path` (the user
/// visible behaviour) and `build_device_tables` (route details).

fn dyn_device(name : String, text : String) -> @CfgDoctor.DeviceCfg {
  { name, cfg: @CfgDoctor.parse_config(text) }
}

fn steps_text(steps : Array[String]) -> String {
  let mut out = ""
  for step in steps {
    out = out + step + "\n"
  }
  out
}

///|
/// Three-router OSPF chain with NO static routes: R1 LAN
/// 192.168.1.0/24, links 10.0.12.0/30 and 10.0.23.0/30, R3 LAN
/// 192.168.3.0/24. `r3_area`/`r1_extra`/`r3_extra` vary the fault.
fn ospf_chain(
  r3_area : String,
  r1_extra : String,
  r3_extra : String,
) -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    r1_extra +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.23.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 192.168.3.1 255.255.255.0\n" +
    " no shutdown\n" +
    r3_extra +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area " + r3_area + "\n"
  [dyn_device("R1", r1), dyn_device("R2", r2), dyn_device("R3", r3)]
}

test "ospf: path delivers LAN to LAN with no static routes" {
  let devices = ospf_chain("0", "", "")
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(result.verdict, "delivered")
  assert_eq(result.devices.length(), 3)
  assert_eq(result.hops[0].nexthop, "10.0.12.2")
  assert_true(
    steps_text(result.hops[0].steps).contains(
      "ospf 192.168.3.0/24 via 10.0.12.2 [area 0.0.0.0 cost 3]",
    ),
  )
  // Return direction is learned the same way.
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(both.verdict, "delivered")
  assert_true(both.symmetric)
}

test "ospf: area mismatch on the far link means no adjacency, no route" {
  // R3 runs area 1, R2 area 0: no adjacency, R3's LAN is never
  // originated into R1's table — the forwarding consequence of the
  // topology check's ospf-area-mismatch finding.
  let result = @CfgDoctor.simulate_path(
    ospf_chain("1", "", ""), "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(result.verdict, "no-route")
  assert_eq(result.devices.length(), 1)
}

test "ospf: shutdown direct link reroutes via the transit router" {
  // Triangle R1-R2-R3 plus a direct R1-R3 link 10.0.13.0/30.
  let r1_extra =
    "interface GigabitEthernet0/2\n ip address 10.0.13.1 255.255.255.252\n" +
    " no shutdown\n"
  let direct = @CfgDoctor.simulate_path(
    ospf_chain(
      "0",
      r1_extra,
      "interface GigabitEthernet0/2\n" +
      " ip address 10.0.13.2 255.255.255.252\n no shutdown\n",
    ),
    "192.168.1.50",
    "192.168.3.50",
    "tcp",
    443,
  )
  assert_eq(direct.verdict, "delivered")
  assert_eq(direct.devices.length(), 2)
  let rerouted = @CfgDoctor.simulate_path(
    ospf_chain(
      "0",
      r1_extra,
      "interface GigabitEthernet0/2\n" +
      " ip address 10.0.13.2 255.255.255.252\n shutdown\n",
    ),
    "192.168.1.50",
    "192.168.3.50",
    "tcp",
    443,
  )
  assert_eq(rerouted.verdict, "delivered")
  assert_eq(rerouted.devices.length(), 3)
  assert_eq(rerouted.hops[0].nexthop, "10.0.12.2")
}

test "ospf: static route shadows OSPF, longer OSPF prefix beats default" {
  // AD 1 vs 110 for the same prefix: the static wins.
  let shadowed = @CfgDoctor.simulate_path(
    ospf_chain("0", "ip route 192.168.3.0 255.255.255.0 10.0.12.2\n", ""),
    "192.168.1.50",
    "192.168.3.50",
    "tcp",
    443,
  )
  assert_eq(shadowed.verdict, "delivered")
  assert_true(
    steps_text(shadowed.hops[0].steps).contains(
      "static 192.168.3.0/24 via 10.0.12.2",
    ),
  )
  // But a /24 OSPF route beats a static default (longest prefix
  // is decided before administrative distance).
  let tables = @CfgDoctor.build_device_tables(
    ospf_chain("0", "ip route 0.0.0.0 0.0.0.0 10.0.12.2\n", ""),
  )
  match @CfgDoctor.lookup_route(tables[0], @CfgDoctor.parse_ipv4("192.168.3.50")) {
    Some(entry) => assert_eq(entry.kind, "ospf")
    None => assert_true(false)
  }
  match @CfgDoctor.lookup_route(tables[0], @CfgDoctor.parse_ipv4("203.0.113.9")) {
    Some(entry) => assert_eq(entry.kind, "static")
    None => assert_true(false)
  }
}

///|
/// Two-router eBGP pair originating their LANs. `r2_bgp` replaces
/// R2's whole BGP block so tests can break the session.
fn ebgp_pair(r2_bgp : String) -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router bgp 65001\n neighbor 10.0.12.2 remote-as 65002\n" +
    " network 192.168.1.0 mask 255.255.255.0\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 192.168.2.1 255.255.255.0\n" +
    " no shutdown\n" +
    r2_bgp
  [dyn_device("R1", r1), dyn_device("R2", r2)]
}

test "ebgp: originated LANs are reachable both ways" {
  let devices = ebgp_pair(
    "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n" +
    " network 192.168.2.0 mask 255.255.255.0\n",
  )
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.2.50", "tcp", 443,
  )
  assert_eq(both.verdict, "delivered")
  assert_true(
    steps_text(both.forward.hops[0].steps).contains(
      "ebgp 192.168.2.0/24 via 10.0.12.2 [AS 65002]",
    ),
  )
}

test "ebgp: non-mutual neighbour statement means no session, no route" {
  let result = @CfgDoctor.simulate_path(
    ebgp_pair("router bgp 65002\n network 192.168.2.0 mask 255.255.255.0\n"),
    "192.168.1.50",
    "192.168.2.50",
    "tcp",
    443,
  )
  assert_eq(result.verdict, "no-route")
}

test "ebgp: neighbour not directly connected needs multihop, stays down" {
  // R1 points at R2's LAN address instead of the link address.
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router bgp 65001\n neighbor 192.168.2.1 remote-as 65002\n" +
    " network 192.168.1.0 mask 255.255.255.0\n"
  let devices = ebgp_pair(
    "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n" +
    " network 192.168.2.0 mask 255.255.255.0\n",
  )
  devices[0] = dyn_device("R1", r1)
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.2.50", "tcp", 443,
  )
  assert_eq(result.verdict, "no-route")
}

test "ebgp: network statement absent from RIB is not originated" {
  let result = @CfgDoctor.simulate_path(
    ebgp_pair(
      "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n" +
      " network 203.0.113.0 mask 255.255.255.0\n",
    ),
    "192.168.1.50",
    "192.168.2.50",
    "tcp",
    443,
  )
  assert_eq(result.verdict, "no-route")
}

test "ebgp: transitive advertisement carries the full AS path" {
  // R1 (65001) - R2 (65002) - R3 (65003); R1 reaches R3's LAN via
  // R2's readvertisement, AS path 65002 65003.
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n" +
    " neighbor 10.0.23.2 remote-as 65003\n"
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.23.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 192.168.3.1 255.255.255.0\n" +
    " no shutdown\n" +
    "router bgp 65003\n neighbor 10.0.23.1 remote-as 65002\n" +
    " network 192.168.3.0 mask 255.255.255.0\n"
  let devices = ebgp_pair("")
  devices[1] = dyn_device("R2", r2)
  devices.push(dyn_device("R3", r3))
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(result.verdict, "delivered")
  assert_eq(result.devices.length(), 3)
  assert_true(
    steps_text(result.hops[0].steps).contains(
      "ebgp 192.168.3.0/24 via 10.0.12.2 [AS 65002 65003]",
    ),
  )
}

test "ibgp: next hop kept from eBGP, resolved recursively via OSPF" {
  // R1/R2 in AS 65001 (iBGP over an OSPF link), R2 eBGP to R3
  // (65002). R1's iBGP route to R3's LAN keeps next hop 10.0.23.2,
  // which only OSPF makes resolvable — the classic iBGP/IGP
  // interaction.
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n" +
    "router bgp 65001\n neighbor 10.0.12.2 remote-as 65001\n" +
    " network 192.168.1.0 mask 255.255.255.0\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n" +
    "router bgp 65001\n neighbor 10.0.12.1 remote-as 65001\n" +
    " neighbor 10.0.23.2 remote-as 65002\n"
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.23.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 192.168.3.1 255.255.255.0\n" +
    " no shutdown\n" +
    "router bgp 65002\n neighbor 10.0.23.1 remote-as 65001\n" +
    " network 192.168.3.0 mask 255.255.255.0\n"
  let devices = [
    dyn_device("R1", r1),
    dyn_device("R2", r2),
    dyn_device("R3", r3),
  ]
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(both.verdict, "delivered")
  assert_eq(both.forward.devices.length(), 3)
  let r1_steps = steps_text(both.forward.hops[0].steps)
  assert_true(r1_steps.contains("ibgp 192.168.3.0/24 via 10.0.23.2"))
  assert_true(r1_steps.contains("ospf 10.0.23.0/30 via 10.0.12.2"))
}

test "bgp: AS-path loop prevention keeps own prefix local" {
  // Full eBGP triangle; R3 must not learn its own LAN back via
  // R1/R2 (its AS is in the path), and R1 prefers the direct
  // one-hop path to R3's LAN over the two-hop path via R2.
  let mk = fn(
    name : String,
    lan : String,
    ifaces : String,
    asn : String,
    neighbours : String,
  ) -> @CfgDoctor.DeviceCfg {
    dyn_device(
      name,
      "hostname " + name + "\n" + ifaces + "router bgp " + asn + "\n" +
      neighbours + " network " + lan + " mask 255.255.255.0\n",
    )
  }
  let devices = [
    mk(
      "R1",
      "192.168.1.0",
      "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/2\n ip address 10.0.13.1 255.255.255.252\n" +
      " no shutdown\n",
      "65001",
      " neighbor 10.0.12.2 remote-as 65002\n" +
      " neighbor 10.0.13.2 remote-as 65003\n",
    ),
    mk(
      "R2",
      "192.168.2.0",
      "interface GigabitEthernet0/0\n ip address 192.168.2.1 255.255.255.0\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/1\n ip address 10.0.12.2 255.255.255.252\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/2\n ip address 10.0.23.1 255.255.255.252\n" +
      " no shutdown\n",
      "65002",
      " neighbor 10.0.12.1 remote-as 65001\n" +
      " neighbor 10.0.23.2 remote-as 65003\n",
    ),
    mk(
      "R3",
      "192.168.3.0",
      "interface GigabitEthernet0/0\n ip address 192.168.3.1 255.255.255.0\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/1\n ip address 10.0.23.2 255.255.255.252\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/2\n ip address 10.0.13.2 255.255.255.252\n" +
      " no shutdown\n",
      "65003",
      " neighbor 10.0.23.1 remote-as 65002\n" +
      " neighbor 10.0.13.1 remote-as 65001\n",
    ),
  ]
  let tables = @CfgDoctor.build_device_tables(devices)
  match @CfgDoctor.lookup_route(tables[0], @CfgDoctor.parse_ipv4("192.168.3.50")) {
    Some(entry) => {
      assert_eq(entry.kind, "ebgp")
      assert_eq(entry.detail, "AS 65003")
      assert_eq(entry.nexthop, "10.0.13.2")
    }
    None => assert_true(false)
  }
  match @CfgDoctor.lookup_route(tables[2], @CfgDoctor.parse_ipv4("192.168.3.50")) {
    Some(entry) => assert_eq(entry.kind, "connected")
    None => assert_true(false)
  }
  for entry in tables[2] {
    assert_false(
      (entry.kind == "ebgp" || entry.kind == "ibgp") &&
      entry.network == @CfgDoctor.parse_ipv4("192.168.3.0"),
    )
  }
}
