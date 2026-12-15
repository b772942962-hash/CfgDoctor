fn rules_of(text : String) -> Array[String] {
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
  let names : Array[String] = []
  for issue in issues {
    names.push(issue.rule)
  }
  names
}

test "shutdown interface with an address is flagged" {
  let names = rules_of(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
  )
  assert_true(names.contains("shutdown-with-ip"))
  let ok = rules_of(
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
  )
  assert_false(ok.contains("shutdown-with-ip"))
}

test "duplicate ip and invalid mask are flagged" {
  let names = rules_of(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n" +
    "interface Gi0/1\n ip address 10.0.0.1 255.255.0.255\n",
  )
  assert_true(names.contains("duplicate-ip"))
  assert_true(names.contains("invalid-mask"))
}

test "unreachable route nexthop is flagged, reachable is not" {
  let bad = rules_of(
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n" +
    "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n",
  )
  assert_true(bad.contains("route-nexthop-unreachable"))
  let good = rules_of(
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n" +
    "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n",
  )
  assert_false(good.contains("route-nexthop-unreachable"))
}

test "recursive static routes resolve through other routes" {
  let base =
    "hostname R1\ninterface Gi0/0\n description x\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n"
  // Two levels of recursion ending on a connected subnet: legal.
  let two_level = rules_of(
    base +
    "ip route 10.0.0.0 255.0.0.0 172.16.1.1\n" +
    "ip route 172.16.0.0 255.255.0.0 192.168.1.254\n",
  )
  assert_false(two_level.contains("route-nexthop-unreachable"))
  assert_false(two_level.contains("route-nexthop-loop"))
  // Next hop resolved by the default route: legal.
  let via_default = rules_of(
    base +
    "ip route 10.0.0.0 255.0.0.0 172.16.1.1\n" +
    "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n",
  )
  assert_false(via_default.contains("route-nexthop-unreachable"))
  assert_false(via_default.contains("route-nexthop-loop"))
  // Mutual recursion never reaches a connected subnet: loop.
  let looping = rules_of(
    base +
    "ip route 10.0.0.0 255.0.0.0 172.16.1.1\n" +
    "ip route 172.16.0.0 255.255.0.0 10.1.1.1\n",
  )
  assert_true(looping.contains("route-nexthop-loop"))
  // Chain dead-ends with no covering route: unreachable.
  let dead = rules_of(
    base +
    "ip route 10.0.0.0 255.0.0.0 172.16.1.1\n" +
    "ip route 172.16.0.0 255.255.0.0 203.0.113.1\n",
  )
  assert_true(dead.contains("route-nexthop-unreachable"))
  // A shutdown interface's subnet does not terminate the chain.
  let down = rules_of(
    "hostname R1\ninterface Gi0/0\n description x\n" +
    " ip address 192.168.1.1 255.255.255.0\n shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n",
  )
  assert_true(down.contains("route-nexthop-unreachable"))
}

test "acl shadowing, unbound acl, duplicate vlan, missing description" {
  let names = rules_of(
    "interface Gi0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    "access-list EDGE deny ip any any\n" +
    "access-list EDGE permit tcp any any eq 443\n" +
    "vlan 10\nvlan 10\n",
  )
  assert_true(names.contains("acl-shadowed-entry"))
  assert_true(names.contains("acl-unbound"))
  assert_true(names.contains("duplicate-vlan"))
  assert_true(names.contains("missing-description"))
}

test "undefined acl reference and undefined vlan interface are flagged" {
  let names = rules_of(
    "hostname SW1\n" +
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n" +
    " ip access-group GHOST in\n" +
    "interface Vlan20\n description svi\n ip address 10.0.20.1 255.255.255.0\n" +
    "vlan 10\n",
  )
  assert_true(names.contains("acl-undefined-reference"))
  assert_true(names.contains("vlan-interface-undefined"))
  let ok = rules_of(
    "hostname SW1\n" +
    "interface Vlan10\n description svi\n ip address 10.0.10.1 255.255.255.0\n" +
    " ip access-group EDGE in\n" +
    "access-list EDGE permit ip any any\n" +
    "vlan 10\n",
  )
  assert_false(ok.contains("acl-undefined-reference"))
  assert_false(ok.contains("vlan-interface-undefined"))
}

test "missing hostname and network/broadcast address are flagged" {
  let names = rules_of(
    "interface Gi0/0\n description x\n ip address 192.168.1.0 255.255.255.0\n" +
    "interface Gi0/1\n description y\n ip address 192.168.2.255 255.255.255.0\n",
  )
  assert_true(names.contains("missing-hostname"))
  assert_true(names.contains("ip-is-network-address"))
  // /31 point-to-point links may legitimately use both addresses
  let p2p = rules_of(
    "hostname R1\ninterface Gi0/0\n description p2p\n" +
    " ip address 10.0.0.0 255.255.255.254\n",
  )
  assert_false(p2p.contains("ip-is-network-address"))
  assert_false(p2p.contains("missing-hostname"))
}

test "ospf checks: router-id, wildcard and unmatched network" {
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n" +
    "router ospf 1\n" +
    " network 192.168.1.0 0.0.0.255 area 0\n" +
    " network 10.0.0.0 0.0.255.0 area 0\n" +
    " network 172.16.0.0 0.0.0.255 area 1\n",
  )
  assert_true(names.contains("ospf-missing-router-id"))
  assert_true(names.contains("ospf-invalid-wildcard"))
  assert_true(names.contains("ospf-network-no-interface"))
  let ok = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n" +
    "router ospf 1\n router-id 1.1.1.1\n" +
    " network 192.168.1.0 0.0.0.255 area 0\n",
  )
  assert_false(ok.contains("ospf-missing-router-id"))
  assert_false(ok.contains("ospf-network-no-interface"))
  let dup = rules_of(
    "hostname R1\nrouter ospf 1\n router-id 1.1.1.1\n" +
    "router ospf 2\n router-id 1.1.1.1\n",
  )
  assert_true(dup.contains("ospf-duplicate-router-id"))
}

test "bgp checks: remote-as, local neighbor, ibgp source, network" {
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n" +
    "router bgp 65001\n" +
    " neighbor 10.0.0.2\n" +
    " neighbor 10.0.0.1 remote-as 65002\n" +
    " neighbor 10.0.0.3 remote-as 65001\n" +
    " network 172.16.0.0 mask 255.255.0.0\n",
  )
  assert_true(names.contains("bgp-neighbor-no-remote-as"))
  assert_true(names.contains("bgp-neighbor-is-local"))
  assert_true(names.contains("bgp-ibgp-no-update-source"))
  assert_true(names.contains("bgp-network-not-in-table"))
  let ok = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n" +
    "router bgp 65001\n" +
    " neighbor 10.0.0.2 remote-as 65002\n" +
    " neighbor 10.0.0.3 remote-as 65001\n" +
    " neighbor 10.0.0.3 update-source Loopback0\n" +
    " network 10.0.0.0 mask 255.255.255.0\n",
  )
  assert_false(ok.contains("bgp-neighbor-no-remote-as"))
  assert_false(ok.contains("bgp-ibgp-no-update-source"))
  assert_false(ok.contains("bgp-network-not-in-table"))
}

test "ospf network matching only a shutdown interface is its own warning" {
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n shutdown\n" +
    "router ospf 1\n router-id 1.1.1.1\n network 10.0.0.0 0.0.0.255 area 0\n",
  )
  assert_true(names.contains("ospf-network-shutdown-only"))
  assert_false(names.contains("ospf-network-no-interface"))
  let up = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n" +
    "router ospf 1\n router-id 1.1.1.1\n network 10.0.0.0 0.0.0.255 area 0\n",
  )
  assert_false(up.contains("ospf-network-shutdown-only"))
}

test "bgp neighbor with no route at all can never establish" {
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "router bgp 65001\n neighbor 203.0.113.1 remote-as 65002\n",
  )
  assert_true(names.contains("bgp-neighbor-unreachable"))
  // Directly connected eBGP peer: no reachability complaint.
  let ok = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "router bgp 65001\n neighbor 192.168.1.2 remote-as 65002\n",
  )
  assert_false(ok.contains("bgp-neighbor-unreachable"))
  assert_false(ok.contains("bgp-ebgp-not-connected"))
  // Peer on a shutdown interface's subnet: connected route is not
  // installed, so this is unreachable, not merely down.
  let down = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n shutdown\n" +
    "router bgp 65001\n neighbor 192.168.1.2 remote-as 65002\n",
  )
  assert_true(down.contains("bgp-neighbor-unreachable"))
}

test "bgp neighbor reachability stays silent when OSPF could carry it" {
  // iBGP loopback peers are normally reached via the IGP; with an
  // OSPF process present the single config cannot prove the peer
  // unreachable, so the checker must not guess.
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "router ospf 1\n router-id 1.1.1.1\n network 192.168.1.0 0.0.0.255 area 0\n" +
    "router bgp 65001\n neighbor 2.2.2.2 remote-as 65001\n" +
    " neighbor 2.2.2.2 update-source Loopback0\n",
  )
  assert_false(names.contains("bgp-neighbor-unreachable"))
}

test "ebgp peer reached only via static/default warns about multihop" {
  let names = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n" +
    "router bgp 65001\n neighbor 203.0.113.1 remote-as 65002\n",
  )
  assert_true(names.contains("bgp-ebgp-not-connected"))
  assert_false(names.contains("bgp-neighbor-unreachable"))
  // iBGP via a static route is a normal design: no warning.
  let ibgp = rules_of(
    "hostname R1\n" +
    "interface Gi0/0\n description x\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "ip route 2.2.2.2 255.255.255.255 192.168.1.254\n" +
    "router bgp 65001\n neighbor 2.2.2.2 remote-as 65001\n" +
    " neighbor 2.2.2.2 update-source Loopback0\n",
  )
  assert_false(ibgp.contains("bgp-ebgp-not-connected"))
  assert_false(ibgp.contains("bgp-neighbor-unreachable"))
}
