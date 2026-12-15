///|
/// Three-router chain: R1 LAN 192.168.1.0/24, R1-R2 link
/// 10.0.12.0/30, R2-R3 link 10.0.23.0/30, R3 LAN 192.168.3.0/24.
fn path_devices(r2_extra : String) -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description LAN\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description to R2\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.12.2\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " description to R1\n ip address 10.0.12.2 255.255.255.252\n" +
    r2_extra +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description to R3\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "ip route 192.168.3.0 255.255.255.0 10.0.23.2\n" +
    "ip route 192.168.1.0 255.255.255.0 10.0.12.1\n"
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n" +
    " description to R2\n ip address 10.0.23.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description LAN\n ip address 192.168.3.1 255.255.255.0\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.23.1\n"
  [
    { name: "R1", cfg: @CfgDoctor.parse_config(r1) },
    { name: "R2", cfg: @CfgDoctor.parse_config(r2) },
    { name: "R3", cfg: @CfgDoctor.parse_config(r3) },
  ]
}

test "path: three-device chain delivers LAN to LAN" {
  let result = @CfgDoctor.simulate_path(
    path_devices(""), "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(result.verdict, "delivered")
  assert_eq(result.devices.length(), 3)
  assert_eq(result.devices[0], "R1")
  assert_eq(result.devices[2], "R3")
  assert_eq(result.hops.length(), 3)
  assert_eq(result.hops[1].ingress_interface, "GigabitEthernet0/0")
  assert_eq(result.hops[1].nexthop, "10.0.23.2")
  assert_eq(result.hops[2].nexthop, "")
}

test "path: transit inbound ACL on the middle device blocks" {
  // The source is on none of R2's subnets, so single-device reach
  // on R2 would never evaluate this ACL; path simulation knows the
  // packet arrives on GigabitEthernet0/0 and must apply it.
  let devices = path_devices(" ip access-group TRANSIT-IN in\n")
  let r2 = devices[1].cfg
  let single = @CfgDoctor.simulate_reach(
    r2, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  // ACL TRANSIT-IN is undefined here, but single-device reach does
  // not even consult it for a transit source.
  assert_eq(single.verdict, "reachable")
  let blocked_devices = path_devices(
    " ip access-group TRANSIT-IN in\n",
  )
  // Append the ACL definition by reparsing R2 with it included.
  let r2_text =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.252\n" +
    " ip access-group TRANSIT-IN in\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.23.1 255.255.255.252\n no shutdown\n" +
    "access-list TRANSIT-IN deny tcp any any eq 443\n" +
    "access-list TRANSIT-IN permit ip any any\n" +
    "ip route 192.168.3.0 255.255.255.0 10.0.23.2\n"
  blocked_devices[1] = { name: "R2", cfg: @CfgDoctor.parse_config(r2_text) }
  let result = @CfgDoctor.simulate_path(
    blocked_devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(result.verdict, "blocked-by-acl")
  assert_eq(result.devices.length(), 2)
  assert_eq(result.hops[1].device, "R2")
  // Same path on another port passes the ACL and delivers.
  let ok = @CfgDoctor.simulate_path(
    blocked_devices, "192.168.1.50", "192.168.3.50", "tcp", 80,
  )
  assert_eq(ok.verdict, "delivered")
}

test "path: missing route on the middle device is no-route there" {
  let devices = path_devices("")
  let r2_text =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.23.1 255.255.255.252\n no shutdown\n"
  devices[1] = { name: "R2", cfg: @CfgDoctor.parse_config(r2_text) }
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(result.verdict, "no-route")
  assert_eq(result.hops[1].device, "R2")
}

test "path: mutual defaults loop between two devices" {
  let a =
    "hostname A\ninterface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.0.1 255.255.255.252\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.0.2\n"
  let b =
    "hostname B\ninterface GigabitEthernet0/0\n" +
    " ip address 10.0.0.2 255.255.255.252\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.0.1\n"
  let devices : Array[@CfgDoctor.DeviceCfg] = [
    { name: "A", cfg: @CfgDoctor.parse_config(a) },
    { name: "B", cfg: @CfgDoctor.parse_config(b) },
  ]
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "8.8.8.8", "ip", -1,
  )
  assert_eq(result.verdict, "loop")
  assert_eq(result.devices.length(), 2)
}

test "path: next hop owned by no supplied device exits topology" {
  let devices = path_devices("")
  let result = @CfgDoctor.simulate_path(
    [devices[0]], "192.168.1.50", "8.8.8.8", "ip", -1,
  )
  assert_eq(result.verdict, "unknown-nexthop")
  assert_eq(result.hops[0].nexthop, "10.0.12.2")
}

test "path: source on no supplied subnet is no-ingress" {
  let result = @CfgDoctor.simulate_path(
    path_devices(""), "172.16.0.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(result.verdict, "no-ingress")
  assert_eq(result.hops.length(), 0)
}

test "path: two gateways on the source LAN is ambiguous-start" {
  let devices = path_devices("")
  let r1b =
    "hostname R1B\ninterface GigabitEthernet0/0\n" +
    " ip address 192.168.1.254 255.255.255.0\n no shutdown\n"
  devices.push({ name: "R1B", cfg: @CfgDoctor.parse_config(r1b) })
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(result.verdict, "ambiguous-start")
}

test "path: duplicate next-hop address across devices is ambiguous" {
  let devices = path_devices("")
  let clone =
    "hostname R2CLONE\ninterface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.252\n no shutdown\n"
  devices.push({ name: "R2CLONE", cfg: @CfgDoctor.parse_config(clone) })
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(result.verdict, "ambiguous-nexthop")
}

test "path: destination is a far device's own address" {
  let result = @CfgDoctor.simulate_path(
    path_devices(""), "192.168.1.50", "192.168.3.1", "icmp", -1,
  )
  assert_eq(result.verdict, "delivered")
  assert_eq(result.devices.length(), 3)
}

test "path: link mask mismatch is flagged but still forwards" {
  let devices = path_devices("")
  // R2's side of the R1-R2 link uses a /32: it no longer considers
  // 10.0.12.1 on-link. Forwarding in the model still works (the
  // route recursion on R1 is unaffected), but the mismatch must be
  // surfaced because return traffic would break.
  let r2_text =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.255\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.23.1 255.255.255.252\n no shutdown\n" +
    "ip route 192.168.3.0 255.255.255.0 10.0.23.2\n"
  devices[1] = { name: "R2", cfg: @CfgDoctor.parse_config(r2_text) }
  let result = @CfgDoctor.simulate_path(
    devices, "192.168.1.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(result.verdict, "delivered")
  let mut flagged = false
  for step in result.steps {
    if step.has_prefix("warning: link mask mismatch") {
      flagged = true
    }
  }
  assert_true(flagged)
}

test "path: text and JSON renderers carry verdict and chain" {
  let result = @CfgDoctor.simulate_path(
    path_devices(""), "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  let text = @CfgDoctor.render_path_text(result)
  assert_true(text.has_prefix("CfgDoctor path: delivered"))
  let json = @CfgDoctor.render_path_json(result)
  assert_true(json.contains("\"schema\": \"cfgdoctor.path/v1\""))
  assert_true(json.contains("\"devices\": [\"R1\", \"R2\", \"R3\"]"))
  assert_true(json.contains("\"ingress_interface\": \"GigabitEthernet0/0\""))
}

test "path --return: symmetric chain delivers both ways" {
  let both = @CfgDoctor.simulate_bidirectional_path(
    path_devices(""), "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(both.verdict, "delivered")
  assert_eq(both.forward.verdict, "delivered")
  assert_eq(both.return_path.verdict, "delivered")
  assert_true(both.symmetric)
  assert_eq(both.return_path.devices[0], "R3")
  assert_eq(both.return_path.devices[2], "R1")
  // Reply destination port is ephemeral/unspecified, not 443.
  assert_eq(both.return_path.dport, -1)
}

test "path --return: missing return route is one-way connectivity" {
  // R2 loses its route back to the R1 LAN: forward still delivers
  // (R2 knows 192.168.3.0/24), replies die on R2 with no-route.
  let devices = path_devices("")
  let r2_text =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.23.1 255.255.255.252\n no shutdown\n" +
    "ip route 192.168.3.0 255.255.255.0 10.0.23.2\n"
  devices[1] = { name: "R2", cfg: @CfgDoctor.parse_config(r2_text) }
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(both.forward.verdict, "delivered")
  assert_eq(both.return_path.verdict, "no-route")
  assert_eq(both.verdict, "return-no-route")
  assert_true(!both.symmetric)
}

test "path --return: ACL on the return ingress blocks only replies" {
  // TRANSIT-RET on R2's R3-facing interface: forward traffic enters
  // R2 on GigabitEthernet0/0 and never sees it; replies enter on
  // GigabitEthernet0/1 and are denied.
  let devices = path_devices("")
  let r2_text =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.12.2 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.23.1 255.255.255.252\n" +
    " ip access-group TRANSIT-RET in\n no shutdown\n" +
    "access-list TRANSIT-RET deny ip any host 192.168.1.50\n" +
    "access-list TRANSIT-RET permit ip any any\n" +
    "ip route 192.168.3.0 255.255.255.0 10.0.23.2\n" +
    "ip route 192.168.1.0 255.255.255.0 10.0.12.1\n"
  devices[1] = { name: "R2", cfg: @CfgDoctor.parse_config(r2_text) }
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  assert_eq(both.forward.verdict, "delivered")
  assert_eq(both.verdict, "return-blocked-by-acl")
}

test "path --return: asymmetric return via a fourth device warns" {
  // Forward R1 -> R2 -> R3; R3's default points at R4, which hands
  // replies straight to R1. Both deliver, chains do not mirror.
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 192.168.1.1 255.255.255.0\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.12.1 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/2\n" +
    " ip address 10.0.14.2 255.255.255.252\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.12.2\n"
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.23.2 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 192.168.3.1 255.255.255.0\n no shutdown\n" +
    "interface GigabitEthernet0/2\n" +
    " ip address 10.0.34.2 255.255.255.252\n no shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 10.0.34.1\n"
  let r4 =
    "hostname R4\n" +
    "interface GigabitEthernet0/0\n" +
    " ip address 10.0.34.1 255.255.255.252\n no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.14.1 255.255.255.252\n no shutdown\n" +
    "ip route 192.168.1.0 255.255.255.0 10.0.14.2\n"
  let devices = path_devices("")
  devices[0] = { name: "R1", cfg: @CfgDoctor.parse_config(r1) }
  devices[2] = { name: "R3", cfg: @CfgDoctor.parse_config(r3) }
  devices.push({ name: "R4", cfg: @CfgDoctor.parse_config(r4) })
  let both = @CfgDoctor.simulate_bidirectional_path(
    devices, "192.168.1.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(both.verdict, "delivered")
  assert_true(!both.symmetric)
  assert_eq(both.return_path.devices[1], "R4")
  let mut warned = false
  for step in both.steps {
    if step.has_prefix("warning: asymmetric path") {
      warned = true
    }
  }
  assert_true(warned)
}

test "path --return: forward failure keeps the forward verdict" {
  let both = @CfgDoctor.simulate_bidirectional_path(
    path_devices(""), "10.9.9.50", "192.168.3.50", "ip", -1,
  )
  assert_eq(both.forward.verdict, "no-ingress")
  assert_eq(both.verdict, "no-ingress")
}

test "path --return: renderers carry combined verdict and return trace" {
  let both = @CfgDoctor.simulate_bidirectional_path(
    path_devices(""), "192.168.1.50", "192.168.3.50", "tcp", 443,
  )
  let text = @CfgDoctor.render_bidirectional_path_text(both)
  assert_true(text.has_prefix("CfgDoctor path (bidirectional): delivered"))
  assert_true(text.contains("  forward: delivered"))
  assert_true(text.contains("  return: delivered"))
  let json = @CfgDoctor.render_bidirectional_path_json(both)
  assert_true(json.contains("\"verdict\": \"delivered\""))
  assert_true(json.contains("\"forward_verdict\": \"delivered\""))
  assert_true(json.contains("\"symmetric\": true"))
  assert_true(json.contains("\"return\": {"))
  assert_true(json.contains("\"devices\": [\"R3\", \"R2\", \"R1\"]"))
}
