///|
/// Resilience-sweep tests: redundant triangle reroutes, linear
/// chain is critical, a backup path blocked by an ACL is lost
/// (not "rerouted"), and baseline-undelivered flows are never
/// blamed on a link failure.

fn rs_device(name : String, text : String) -> @CfgDoctor.DeviceCfg {
  { name, cfg: @CfgDoctor.parse_config(text) }
}

///|
/// OSPF triangle: each router has a LAN and links to both peers,
/// so any single link failure still leaves a two-hop path.
/// `r3_acl` optionally binds a deny-tcp ACL inbound on R3's
/// R1-facing interface: harmless while R1-R2 is up, fatal to the
/// reroute when it is not.
fn rs_triangle(r3_acl : Bool) -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/2\n ip address 10.0.13.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.2.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.2 255.255.255.252\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/2\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  let acl = if r3_acl {
    " ip access-group TRANSIT in\n"
  } else {
    ""
  }
  let r3 =
    "hostname R3\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.3.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.13.2 255.255.255.252\n" +
    acl +
    " no shutdown\n" +
    "interface GigabitEthernet0/2\n ip address 10.0.23.2 255.255.255.252\n" +
    " no shutdown\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n" +
    "access-list TRANSIT deny tcp any any\n" +
    "access-list TRANSIT permit ip any any\n"
  [rs_device("R1", r1), rs_device("R2", r2), rs_device("R3", r3)]
}

///|
/// OSPF chain R1-R2-R3 with LANs only on the ends: both links
/// are single points of failure.
fn rs_chain() -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
    " no shutdown\n" +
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
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  [rs_device("R1", r1), rs_device("R2", r2), rs_device("R3", r3)]
}

test "resilience: OSPF triangle survives every single link failure" {
  let report = @CfgDoctor.check_resilience(rs_triangle(false), [])
  assert_eq(report.links_total, 3)
  assert_eq(report.links_tested, 3)
  assert_true(report.baseline_delivered > 0)
  assert_eq(report.baseline_delivered, report.probes)
  assert_eq(report.critical_links, 0)
  assert_eq(report.worst_lost, 0)
  assert_eq(@CfgDoctor.resilience_exit_code(report), 0)
  // Redundancy actually reroutes: at least one failure moves a
  // flow onto a different device chain instead of it silently
  // never having used the link.
  let mut reroutes = 0
  for failure in report.failures {
    assert_eq(failure.lost.length(), 0)
    assert_eq(failure.surviving, report.baseline_delivered)
    reroutes = reroutes + failure.rerouted.length()
  }
  assert_true(reroutes > 0)
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("RESILIENT"))
  let json = @CfgDoctor.render_resilience_json(report)
  assert_true(json.contains("\"schema\": \"cfgdoctor.resilience/v1\""))
  assert_true(json.contains("\"critical_links\": 0"))
}

test "resilience: linear chain links are critical" {
  let report = @CfgDoctor.check_resilience(rs_chain(), [])
  assert_eq(report.links_total, 2)
  assert_true(report.baseline_delivered > 0)
  assert_eq(report.critical_links, 2)
  assert_eq(report.worst_lost, report.baseline_delivered)
  assert_eq(@CfgDoctor.resilience_exit_code(report), 1)
  for failure in report.failures {
    assert_eq(failure.surviving, 0)
    assert_eq(failure.lost.length(), report.baseline_delivered)
  }
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("[CRITICAL] R1 GigabitEthernet0/1 <-> R2"))
  assert_true(text.contains("NOT RESILIENT"))
}

test "resilience: backup path blocked by ACL counts as lost, not rerouted" {
  // Explicit tcp/443 flow R1 LAN -> R2 LAN: direct while R1-R2
  // is up; the only reroute enters R3 through its deny-tcp ACL.
  let flow : @CfgDoctor.FlowSpec = {
    from_ip: "192.168.1.50",
    to_ip: "192.168.2.50",
    proto: "tcp",
    dport: 443,
  }
  let report = @CfgDoctor.check_resilience(rs_triangle(true), [flow])
  assert_eq(report.probes, 1)
  assert_eq(report.baseline_delivered, 1)
  assert_eq(report.critical_links, 1)
  let mut saw_blocked = false
  for failure in report.failures {
    for item in failure.lost {
      if item.contains("blocked-by-acl") {
        saw_blocked = true
      }
    }
  }
  assert_true(saw_blocked)
  // Same flow as generic IP slips past the tcp-only ACL: the
  // triangle is resilient again, proving the loss above is the
  // ACL and not missing routes.
  let ip_flow : @CfgDoctor.FlowSpec = {
    from_ip: "192.168.1.50",
    to_ip: "192.168.2.50",
    proto: "ip",
    dport: -1,
  }
  let ip_report = @CfgDoctor.check_resilience(rs_triangle(true), [ip_flow])
  assert_eq(ip_report.critical_links, 0)
}

test "resilience: baseline-undelivered flows are not blamed on links" {
  // Destination LAN exists on no device: undelivered intact, so
  // no link can be critical for it, and the report must say
  // the sweep proves nothing rather than claim resilience.
  let flow : @CfgDoctor.FlowSpec = {
    from_ip: "192.168.1.50",
    to_ip: "192.168.99.50",
    proto: "ip",
    dport: -1,
  }
  let report = @CfgDoctor.check_resilience(rs_triangle(false), [flow])
  assert_eq(report.baseline_delivered, 0)
  assert_eq(report.critical_links, 0)
  assert_eq(@CfgDoctor.resilience_exit_code(report), 0)
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("INCONCLUSIVE"))
  assert_true(!text.contains("RESILIENT to"))
}

test "resilience: sweep does not mutate the caller's configs" {
  let devices = rs_triangle(false)
  let _ = @CfgDoctor.check_resilience(devices, [])
  for device in devices {
    for iface in device.cfg.interfaces {
      assert_true(!iface.shutdown)
    }
  }
}

test "resilience: no shared links means nothing to sweep" {
  let solo = rs_device(
    "R1",
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n",
  )
  let other = rs_device(
    "R2",
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 192.168.2.1 255.255.255.0\n" +
    " no shutdown\n",
  )
  let report = @CfgDoctor.check_resilience([solo, other], [])
  assert_eq(report.links_total, 0)
  assert_eq(report.failures.length(), 0)
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("No shared links"))
  assert_true(text.contains("INCONCLUSIVE"))
}

test "resilience --devices: triangle device loss orphans only its own LAN" {
  let report = @CfgDoctor.check_resilience_with(rs_triangle(false), [], true)
  assert_eq(report.devices_tested, 3)
  assert_eq(report.critical_devices, 0)
  assert_eq(@CfgDoctor.resilience_exit_code(report), 0)
  for failure in report.device_failures {
    // No transit flow dies, but each dead box takes its own
    // LAN's flows with it -- reported, not hidden, not critical.
    assert_eq(failure.lost.length(), 0)
    assert_true(failure.attached_lost.length() > 0)
    assert_true(failure.surviving > 0)
  }
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("[attached-lost]"))
  assert_true(text.contains("RESILIENT to any single tested link/device"))
  let json = @CfgDoctor.render_resilience_json(report)
  assert_true(json.contains("\"critical_devices\": 0"))
  assert_true(json.contains("\"device_failures\""))
}

test "resilience --devices: chain middle device is a transit SPOF" {
  let report = @CfgDoctor.check_resilience_with(rs_chain(), [], true)
  assert_eq(report.devices_tested, 3)
  // Only R2 carries transit; R1/R3 losses orphan their own LANs.
  assert_eq(report.critical_devices, 1)
  assert_eq(@CfgDoctor.resilience_exit_code(report), 1)
  for failure in report.device_failures {
    if failure.device == "R2" {
      assert_eq(failure.lost.length(), report.baseline_delivered)
      assert_eq(failure.attached_lost.length(), 0)
    } else {
      assert_eq(failure.lost.length(), 0)
      assert_true(failure.attached_lost.length() > 0)
    }
  }
  let text = @CfgDoctor.render_resilience_text(report)
  assert_true(text.contains("[CRITICAL] device R2"))
}

test "resilience: device sweep off by default" {
  let report = @CfgDoctor.check_resilience(rs_triangle(false), [])
  assert_eq(report.devices_tested, 0)
  assert_eq(report.device_failures.length(), 0)
  let json = @CfgDoctor.render_resilience_json(report)
  assert_true(json.contains("\"devices_tested\": 0"))
}
