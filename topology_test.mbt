///|
/// Two routers on a 10.0.0.0/30 link, OSPF area 0 and reciprocal
/// eBGP: the consistent baseline. Parameters break exactly one
/// cross-device invariant at a time while each config alone stays
/// clean — that is the point of the topology checks.
fn topology_pair(
  r2_area : String,
  r2_mask : String,
  r1_remote_as : String,
  r2_bgp : String,
) -> Array[@CfgDoctor.DeviceCfg] {
  let r1 =
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n description to R2\n" +
    " ip address 10.0.0.1 255.255.255.252\n no shutdown\n" +
    "router ospf 1\n router-id 1.1.1.1\n network 10.0.0.0 0.0.0.3 area 0\n" +
    "router bgp 65001\n neighbor 10.0.0.2 remote-as " + r1_remote_as + "\n"
  let r2 =
    "hostname R2\n" +
    "interface GigabitEthernet0/0\n description to R1\n" +
    " ip address 10.0.0.2 " + r2_mask + "\n no shutdown\n" +
    "router ospf 1\n router-id 2.2.2.2\n network 10.0.0.0 0.0.0.3 area " +
    r2_area + "\n" + r2_bgp
  [
    { name: "R1", cfg: @CfgDoctor.parse_config(r1) },
    { name: "R2", cfg: @CfgDoctor.parse_config(r2) },
  ]
}

///|
fn topology_ok() -> Array[@CfgDoctor.DeviceCfg] {
  topology_pair(
    "0", "255.255.255.252", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
}

///|
fn topology_rules(findings : Array[@CfgDoctor.TopologyIssue]) -> Array[String] {
  let rules : Array[String] = []
  for finding in findings {
    rules.push(finding.issue.rule)
  }
  rules
}

test "topology: consistent pair has no cross-device issues" {
  let findings = @CfgDoctor.check_topology(topology_ok())
  assert_eq(findings.length(), 0)
  assert_eq(@CfgDoctor.topology_exit_code(findings), 0)
}

test "topology: ospf area mismatch on the shared link is an error" {
  // Each config alone is clean; only the comparison sees that no
  // adjacency can form on the link.
  let devices = topology_pair(
    "1", "255.255.255.252", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  assert_eq(@CfgDoctor.check_config(devices[0].cfg).length(), 0)
  assert_eq(@CfgDoctor.check_config(devices[1].cfg).length(), 0)
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-ospf-area-mismatch")
  assert_eq(findings[0].issue.severity, "error")
  assert_eq(@CfgDoctor.topology_exit_code(findings), 1)
}

test "topology: area 0 and 0.0.0.0 are the same area" {
  let devices = topology_pair(
    "0.0.0.0", "255.255.255.252", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  assert_eq(@CfgDoctor.check_topology(devices).length(), 0)
}

test "topology: most specific ospf network statement decides the area" {
  // R2 also has a broad area-1 statement; the /30 statement is
  // more specific, so the link still runs area 0 (the legitimate
  // overlap pattern single-config checks deliberately allow).
  let devices = topology_pair(
    "0", "255.255.255.252", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n" +
    "router ospf 2\n router-id 2.2.2.3\n network 10.0.0.0 0.0.0.255 area 1\n",
  )
  assert_eq(@CfgDoctor.check_topology(devices).length(), 0)
}

test "topology: duplicate hostname, ip and router-id across devices" {
  let one = "hostname R1\ninterface Gi0/0\n description x\n" +
    " ip address 10.0.0.1 255.255.255.0\n no shutdown\n" +
    "router ospf 1\n router-id 1.1.1.1\n network 10.0.0.0 0.0.0.255 area 0\n"
  let devices : Array[@CfgDoctor.DeviceCfg] = [
    { name: "R1", cfg: @CfgDoctor.parse_config(one) },
    { name: "R1-copy", cfg: @CfgDoctor.parse_config(one) },
  ]
  let rules = topology_rules(@CfgDoctor.check_topology(devices))
  assert_true(rules.contains("topology-duplicate-hostname"))
  assert_true(rules.contains("topology-duplicate-ip"))
  assert_true(rules.contains("topology-duplicate-ospf-router-id"))
  assert_eq(rules.length(), 3)
}

test "topology: subnet mask mismatch on a shared link warns" {
  let devices = topology_pair(
    "0", "255.255.255.0", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-subnet-mask-mismatch")
  assert_eq(findings[0].issue.severity, "warning")
  assert_eq(@CfgDoctor.topology_exit_code(findings), 0)
}

test "topology: bgp remote-as contradicting the peer local AS" {
  let devices = topology_pair(
    "0", "255.255.255.252", "65099",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-bgp-remote-as-mismatch")
  assert_true(findings[0].issue.message.contains("65002"))
}

test "topology: bgp neighbour without reciprocal statement warns" {
  let devices = topology_pair(
    "0", "255.255.255.252", "65002", "router bgp 65002\n",
  )
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-bgp-neighbor-not-reciprocated")
  assert_eq(findings[0].issue.severity, "warning")
}

test "topology: peer with no bgp is an error, outside peer is silent" {
  let devices = topology_pair("0", "255.255.255.252", "65002", "")
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-bgp-neighbor-not-reciprocated")
  assert_eq(findings[0].issue.severity, "error")
  // A neighbour owned by no supplied device (ISP peer) is outside
  // the model and must not be judged.
  let outside : Array[@CfgDoctor.DeviceCfg] = [
    {
      name: "R1",
      cfg: @CfgDoctor.parse_config(
        "hostname R1\ninterface Gi0/0\n description uplink\n" +
        " ip address 10.0.0.1 255.255.255.252\n no shutdown\n" +
        "router bgp 65001\n neighbor 203.0.113.1 remote-as 64500\n" +
        "ip route 203.0.113.0 255.255.255.0 10.0.0.2\n",
      ),
    },
    {
      name: "R2",
      cfg: @CfgDoctor.parse_config(
        "hostname R2\ninterface Gi0/0\n description to R1\n" +
        " ip address 10.0.0.2 255.255.255.252\n no shutdown\n",
      ),
    },
  ]
  assert_eq(@CfgDoctor.check_topology(outside).length(), 0)
}

test "topology: rule configuration gates findings like diagnosis" {
  let devices = topology_pair(
    "0", "255.255.255.0", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  let (gate, err) = @CfgDoctor.parse_rule_config(
    ["topology-subnet-mask-mismatch"], [], [],
  )
  assert_eq(err, "")
  assert_eq(@CfgDoctor.check_topology_with(devices, gate).length(), 0)
  let (promote, err2) = @CfgDoctor.parse_rule_config(
    [], [], ["topology-subnet-mask-mismatch=error"],
  )
  assert_eq(err2, "")
  let findings = @CfgDoctor.check_topology_with(devices, promote)
  assert_eq(@CfgDoctor.topology_exit_code(findings), 1)
}

test "topology: json report carries schema, devices and summary" {
  let devices = topology_pair(
    "1", "255.255.255.252", "65002",
    "router bgp 65002\n neighbor 10.0.0.1 remote-as 65001\n",
  )
  let findings = @CfgDoctor.check_topology(devices)
  let json = @CfgDoctor.render_topology_json(devices, findings)
  assert_true(json.contains("\"schema\": \"cfgdoctor.topology/v1\""))
  assert_true(json.contains("\"devices\": [\"R1\", \"R2\"]"))
  assert_true(json.contains("\"errors\": 1"))
  assert_true(json.contains("topology-ospf-area-mismatch"))
  let text = @CfgDoctor.render_topology_text(devices, findings)
  assert_true(text.contains("[R1 line"))
}

test "parse_args: topology command validation" {
  let ok = @CfgDoctor.parse_args([
    "topology", "a.cfg", "b.cfg", "--json",
    "--disable", "topology-duplicate-hostname",
  ])
  assert_eq(ok.error, "")
  assert_eq(ok.command, "topology")
  assert_true(@CfgDoctor.parse_args(["topology", "a.cfg"]).error != "")
  assert_true(
    @CfgDoctor.parse_args(["topology", "a.cfg", "b.cfg", "--fix"])
    .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "topology", "a.cfg", "b.cfg", "--from", "10.0.0.1",
    ]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "topology", "a.cfg", "b.cfg", "--flow", "10.0.0.1>10.0.0.2",
    ]).error != "",
  )
}

test "topology: link findings are deduplicated per segment, not per interface pair" {
  let mut r1 = "hostname R1\n"
  let mut r2 = "hostname R2\n"
  for i = 1; i <= 20; i = i + 1 {
    r1 = r1 + "interface Gi0/" + i.to_string() +
      "\n description x\n ip address 10.0.0." + i.to_string() +
      " 255.255.255.0\n no shutdown\n"
    r2 = r2 + "interface Gi0/" + i.to_string() +
      "\n description x\n ip address 10.0.0." + (100 + i).to_string() +
      " 255.255.255.128\n no shutdown\n"
  }
  let devices : Array[@CfgDoctor.DeviceCfg] = [
    { name: "R1", cfg: @CfgDoctor.parse_config(r1) },
    { name: "R2", cfg: @CfgDoctor.parse_config(r2) },
  ]
  let findings = @CfgDoctor.check_topology(devices)
  assert_eq(findings.length(), 1)
  assert_eq(findings[0].issue.rule, "topology-subnet-mask-mismatch")
}
