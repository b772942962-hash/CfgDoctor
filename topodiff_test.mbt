///|
/// Topology-diff tests: the change single-device diff cannot see —
/// one device's edit black-holing LANs behind another device.

fn td_device(name : String, text : String) -> @CfgDoctor.DeviceCfg {
  { name, cfg: @CfgDoctor.parse_config(text) }
}

///|
/// Three-router OSPF chain, no static routes (same shape as the
/// dynamic-route tests). `r3_area` varies the fault: area 1 on R3
/// drops the R2-R3 adjacency, so 192.168.3.0/24 is never learned.
fn td_ospf_chain(r3_area : String) -> Array[@CfgDoctor.DeviceCfg] {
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
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area " + r3_area + "\n"
  [td_device("R1", r1), td_device("R2", r2), td_device("R3", r3)]
}

fn td_contains(items : Array[String], needle : String) -> Bool {
  for item in items {
    if item.contains(needle) {
      return true
    }
  }
  false
}

test "topodiff: identical snapshots have no changes or regressions" {
  let diff = @CfgDoctor.diff_topologies(td_ospf_chain("0"), td_ospf_chain("0"), [])
  assert_eq(diff.changes.length(), 0)
  assert_eq(diff.rib_changes.length(), 0)
  assert_eq(diff.flow_changes.length(), 0)
  assert_eq(diff.regressions, 0)
  assert_eq(@CfgDoctor.topodiff_exit_code(diff), 0)
  // LAN-to-LAN probes were actually simulated, not skipped.
  assert_true(diff.probes > 0)
}

test "topodiff: OSPF area change on R3 loses flows and learned routes" {
  let diff = @CfgDoctor.diff_topologies(td_ospf_chain("0"), td_ospf_chain("1"), [])
  // The lost LAN-to-LAN flows are regressions even though R3's own
  // config still diagnoses clean.
  let mut lost = 0
  for change in diff.flow_changes {
    if change.kind == "lost" {
      lost = lost + 1
      assert_eq(change.before_verdict, "delivered")
      assert_true(change.after_verdict != "delivered")
    }
  }
  assert_true(lost > 0)
  assert_true(diff.regressions >= lost)
  assert_eq(@CfgDoctor.topodiff_exit_code(diff), 1)
  // R1's config never changed, but its learned route to R3's LAN
  // was withdrawn: the full-table delta must say so.
  assert_true(td_contains(diff.rib_changes, "R1: route withdrawn: ospf 192.168.3.0/24"))
  // Shadowed entries are not routing changes: R2's OSPF route to
  // its own connected /30 never forwards traffic.
  assert_true(!td_contains(diff.rib_changes, "ospf 10.0.23.0/30"))
  // And the cross-device area mismatch is an introduced error.
  let mut area_error = false
  for finding in diff.introduced {
    if finding.issue.rule == "topology-ospf-area-mismatch" &&
      finding.issue.severity == "error" {
      area_error = true
    }
  }
  assert_true(area_error)
}

test "topodiff: fixing the area gains flows back, no regression" {
  let diff = @CfgDoctor.diff_topologies(td_ospf_chain("1"), td_ospf_chain("0"), [])
  let mut gained = 0
  for change in diff.flow_changes {
    if change.kind == "gained" {
      gained = gained + 1
    }
    assert_true(change.kind != "lost")
  }
  assert_true(gained > 0)
  assert_eq(diff.regressions, 0)
  assert_eq(@CfgDoctor.topodiff_exit_code(diff), 0)
}

test "topodiff: explicit flow probes replace auto probes" {
  let flows : Array[@CfgDoctor.FlowSpec] = [
    { from_ip: "192.168.1.50", to_ip: "192.168.3.50", proto: "tcp", dport: 443 },
  ]
  let diff = @CfgDoctor.diff_topologies(td_ospf_chain("0"), td_ospf_chain("1"), flows)
  assert_eq(diff.probes, 1)
  assert_eq(diff.flow_changes.length(), 1)
  assert_eq(diff.flow_changes[0].kind, "lost")
  assert_eq(diff.flow_changes[0].before_chain, "R1 -> R2 -> R3")
}

test "topodiff: added and removed devices are named, not paired" {
  let before = td_ospf_chain("0")
  let after = [before[0], before[1]]
  let diff = @CfgDoctor.diff_topologies(before, after, [])
  assert_eq(diff.devices_removed.length(), 1)
  assert_eq(diff.devices_removed[0], "R3")
  assert_eq(diff.devices_added.length(), 0)
  // Removing R3 loses the flows to its LAN.
  assert_true(diff.regressions > 0)
  let back = @CfgDoctor.diff_topologies(after, before, [])
  assert_eq(back.devices_added.length(), 1)
  assert_eq(back.devices_added[0], "R3")
}

test "topodiff: transit ACL change is a lost flow, not a config error" {
  // R2 gains an inbound ACL denying tcp/443 in transit. Every
  // config still diagnoses clean; only the end-to-end probe sees it.
  let before = td_ospf_chain("0")
  let r2_after =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n" +
    " ip access-group TRANSIT in\n no shutdown\n" +
    "interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n" +
    " no shutdown\n" +
    "access-list TRANSIT deny tcp any any eq 443\n" +
    "access-list TRANSIT permit ip any any\n" +
    "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
  let after = [before[0], td_device("R2", r2_after), before[2]]
  let diff = @CfgDoctor.diff_topologies(before, after, [])
  let mut lost_tcp = 0
  for change in diff.flow_changes {
    if change.kind == "lost" && change.flow.proto == "tcp" {
      lost_tcp = lost_tcp + 1
      assert_eq(change.after_verdict, "blocked-by-acl")
    }
    // Generic IP probes still deliver: the ACL is port-specific.
    assert_true(!(change.kind == "lost" && change.flow.proto == "ip"))
  }
  assert_true(lost_tcp > 0)
  assert_eq(@CfgDoctor.topodiff_exit_code(diff), 1)
}

test "topodiff: rendering names the regression and JSON schema" {
  let diff = @CfgDoctor.diff_topologies(td_ospf_chain("0"), td_ospf_chain("1"), [])
  let text = @CfgDoctor.render_topodiff_text(diff, "before/", "after/")
  assert_true(text.contains("CfgDoctor topology diff: before/ -> after/"))
  assert_true(text.contains("[lost]"))
  assert_true(text.contains("REGRESSION"))
  let json = @CfgDoctor.render_topodiff_json(diff, "before/", "after/")
  assert_true(json.contains("\"schema\": \"cfgdoctor.topodiff/v1\""))
  assert_true(json.contains("\"kind\": \"lost\""))
}

test "topodiff: removing direct link reroutes, path-changed not lost" {
  // Triangle R1-R2-R3 plus a direct R1-R3 link. OSPF prefers the
  // direct link (cost 2 to R3's LAN vs 3 via R2); removing it
  // reroutes through R2 — delivered both ways, different chain,
  // so no regression. (Shutdown would also trip shutdown-with-ip,
  // which is a real introduced error, not a pure reroute.)
  fn triangle(with_direct : Bool) -> Array[@CfgDoctor.DeviceCfg] {
    let r1 =
      "hostname R1\n" +
      "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n" +
      " no shutdown\n" +
      "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n" +
      " no shutdown\n" +
      (if with_direct {
        "interface GigabitEthernet0/2\n ip address 10.0.13.1 255.255.255.252\n" +
        " no shutdown\n"
      } else {
        ""
      }) +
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
      "interface GigabitEthernet0/2\n ip address 10.0.13.2 255.255.255.252\n" +
      " no shutdown\n" +
      "router ospf 1\n network 0.0.0.0 255.255.255.255 area 0\n"
    [td_device("R1", r1), td_device("R2", r2), td_device("R3", r3)]
  }
  let diff = @CfgDoctor.diff_topologies(
    triangle(true), triangle(false), [],
  )
  assert_true(diff.flow_changes.length() > 0)
  for change in diff.flow_changes {
    assert_eq(change.kind, "path-changed")
    assert_eq(change.before_verdict, "delivered")
    assert_eq(change.after_verdict, "delivered")
  }
  assert_eq(diff.regressions, 0)
  assert_eq(@CfgDoctor.topodiff_exit_code(diff), 0)
}
