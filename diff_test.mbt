///|
let diff_base : String = "hostname R1\n" +
  "interface GigabitEthernet0/0\n" +
  " description LAN\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  " ip access-group LAN-IN in\n" +
  " no shutdown\n" +
  "interface GigabitEthernet0/1\n" +
  " description WAN\n" +
  " ip address 203.0.113.2 255.255.255.252\n" +
  " no shutdown\n" +
  "access-list LAN-IN permit ip 192.168.1.0 0.0.0.255 any\n" +
  "access-list LAN-IN deny ip any any\n" +
  "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"

///|
test "diff: identical configs have no changes and no regression" {
  let cfg = @CfgDoctor.parse_config(diff_base)
  let diff = @CfgDoctor.diff_configs(cfg, cfg, [])
  assert_eq(diff.changes.length(), 0)
  assert_eq(diff.rib_changes.length(), 0)
  assert_eq(diff.introduced.length(), 0)
  assert_eq(diff.flow_changes.length(), 0)
  assert_true(diff.probes > 0)
  assert_eq(@CfgDoctor.diff_exit_code(diff), 0)
}

///|
test "diff: removing the default route loses flows and regresses" {
  let old_cfg = @CfgDoctor.parse_config(diff_base)
  let new_cfg = @CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " ip access-group LAN-IN in\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description WAN\n" +
    " ip address 203.0.113.2 255.255.255.252\n" +
    " no shutdown\n" +
    "access-list LAN-IN permit ip 192.168.1.0 0.0.0.255 any\n" +
    "access-list LAN-IN deny ip any any\n",
  )
  let diff = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])
  assert_true(diff.regressions > 0)
  assert_eq(@CfgDoctor.diff_exit_code(diff), 1)
  let text = @CfgDoctor.render_diff_text(diff, "old.cfg", "new.cfg")
  assert_true(
    text.contains("static route removed: 0.0.0.0 0.0.0.0 via 203.0.113.1"),
  )
  assert_true(
    text.contains("route withdrawn: static 0.0.0.0/0 via 203.0.113.1"),
  )
  assert_true(text.contains("[lost]"))
  assert_true(text.contains("REGRESSION"))
}

///|
test "diff: bringing a shutdown uplink up gains flows and resolves the issue" {
  let old_cfg = @CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description WAN\n" +
    " ip address 203.0.113.2 255.255.255.252\n" +
    " shutdown\n" +
    "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n",
  )
  let new_cfg = @CfgDoctor.parse_config(diff_base)
  let flows = match
    @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10/tcp/443") {
    Some(flow) => [flow]
    None => []
  }
  let diff = @CfgDoctor.diff_configs(old_cfg, new_cfg, flows)
  assert_eq(diff.probes, 1)
  assert_eq(diff.flow_changes.length(), 1)
  assert_eq(diff.flow_changes[0].kind, "gained")
  assert_eq(diff.regressions, 0)
  let mut resolved_shutdown = false
  for issue in diff.resolved {
    if issue.rule == "shutdown-with-ip" {
      resolved_shutdown = true
    }
  }
  assert_true(resolved_shutdown)
}

///|
test "diff: ACL deny added in front blocks a previously reachable flow" {
  let old_cfg = @CfgDoctor.parse_config(diff_base)
  let new_cfg = @CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " ip access-group LAN-IN in\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description WAN\n" +
    " ip address 203.0.113.2 255.255.255.252\n" +
    " no shutdown\n" +
    "access-list LAN-IN deny tcp any any eq 443\n" +
    "access-list LAN-IN permit ip 192.168.1.0 0.0.0.255 any\n" +
    "access-list LAN-IN deny ip any any\n" +
    "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n",
  )
  let flows = match
    @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10/tcp/443") {
    Some(flow) => [flow]
    None => []
  }
  let diff = @CfgDoctor.diff_configs(old_cfg, new_cfg, flows)
  assert_eq(diff.flow_changes.length(), 1)
  assert_eq(diff.flow_changes[0].kind, "lost")
  assert_eq(diff.flow_changes[0].after_verdict, "blocked-by-acl")
  assert_true(diff.regressions > 0)
}

///|
test "diff: pure ACL reorder is flagged even with the same entries" {
  let old_cfg = @CfgDoctor.parse_config(diff_base)
  let new_cfg = @CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description LAN\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " ip access-group LAN-IN in\n" +
    " no shutdown\n" +
    "interface GigabitEthernet0/1\n" +
    " description WAN\n" +
    " ip address 203.0.113.2 255.255.255.252\n" +
    " no shutdown\n" +
    "access-list LAN-IN deny ip any any\n" +
    "access-list LAN-IN permit ip 192.168.1.0 0.0.0.255 any\n" +
    "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n",
  )
  let diff = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])
  let text = @CfgDoctor.render_diff_text(diff, "a", "b")
  assert_true(text.contains("entry order changed"))
  // The reorder also really does break LAN egress.
  assert_true(diff.regressions > 0)
}

///|
test "diff: line movement alone introduces no issue" {
  let old_cfg = @CfgDoctor.parse_config(diff_base)
  let new_cfg = @CfgDoctor.parse_config(
    "! a new comment\n! another\n" + diff_base,
  )
  let diff = @CfgDoctor.diff_configs(old_cfg, new_cfg, [])
  assert_eq(diff.changes.length(), 0)
  assert_eq(diff.introduced.length(), 0)
  assert_eq(diff.resolved.length(), 0)
  assert_eq(diff.regressions, 0)
}

///|
test "diff: JSON rendering carries schema and regression count" {
  let cfg = @CfgDoctor.parse_config(diff_base)
  let diff = @CfgDoctor.diff_configs(cfg, cfg, [])
  let json = @CfgDoctor.render_diff_json(diff, "old.cfg", "new.cfg")
  assert_true(json.contains("\"schema\": \"cfgdoctor.diff/v1\""))
  assert_true(json.contains("\"regressions\": 0"))
  assert_true(json.contains("\"flow_changes\": []"))
}

///|
test "parse_flow_spec: valid and invalid forms" {
  match @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10") {
    Some(flow) => {
      assert_eq(flow.proto, "ip")
      assert_eq(flow.dport, -1)
    }
    None => assert_true(false)
  }
  match @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10/udp/53") {
    Some(flow) => {
      assert_eq(flow.proto, "udp")
      assert_eq(flow.dport, 53)
    }
    None => assert_true(false)
  }
  assert_true(@CfgDoctor.parse_flow_spec("192.168.1.50") is None)
  assert_true(@CfgDoctor.parse_flow_spec("bogus>198.51.100.10") is None)
  assert_true(
    @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10/sctp") is None,
  )
  assert_true(
    @CfgDoctor.parse_flow_spec("192.168.1.50>198.51.100.10/tcp/99999") is None,
  )
}
