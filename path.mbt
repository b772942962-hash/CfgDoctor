///|
/// Multi-device path simulation: chain single-device forwarding
/// (`reach.mbt`) across every supplied config until the packet is
/// delivered, blocked, unroutable, looping, or leaves the modelled
/// topology.
///
/// The link between hops is address ownership: when device A
/// forwards to next hop N, the next device is the one whose up
/// interface owns N, and the packet enters it on that interface —
/// so transit inbound ACLs are evaluated, which a single-device
/// simulation structurally cannot see. Where the configs alone do
/// not determine the path, the verdict says so instead of guessing:
/// `no-ingress` (no supplied device has the source on a connected
/// subnet), `ambiguous-start` (several do; the host's gateway
/// choice is not in these configs), `unknown-nexthop` (the next
/// hop belongs to no supplied device — supply its config, or it is
/// outside the modelled set, e.g. an ISP gateway),
/// `ambiguous-nexthop` (several devices own the next-hop address:
/// a duplicate address across devices), and `loop` (forwarding
/// revisits a device).

///|
/// One device in the modelled topology: a display name (hostname
/// or file name) plus its parsed config.
pub(all) struct DeviceCfg {
  name : String
  cfg : Config
}

///|
/// What happened on one device along the path.
pub(all) struct PathHop {
  device : String
  ingress_interface : String // "" on the first device
  egress_interface : String // "" when forwarding never got that far
  nexthop : String // "" for direct/local delivery
  verdict : String // per-device reach verdict
  steps : Array[String] // that device's forwarding trace
}

///|
pub(all) struct PathResult {
  verdict : String // delivered | blocked-by-acl | no-route | loop |
  // no-ingress | ambiguous-start | unknown-nexthop | ambiguous-nexthop
  from_ip : String
  to_ip : String
  proto : String
  dport : Int // -1 = unspecified
  devices : Array[String] // visited devices, in order
  hops : Array[PathHop]
  steps : Array[String] // path-level explanations (start choice, handoffs)
}

///|
/// Simulate one flow across `devices`. The starting device is the
/// one owning the source address, else the unique device with the
/// source on a connected subnet.
pub fn simulate_path(
  devices : Array[DeviceCfg],
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
) -> PathResult {
  let steps : Array[String] = []
  let hops : Array[PathHop] = []
  let visited : Array[Int] = []
  let src = parse_ipv4(from_ip)
  let dst = parse_ipv4(to_ip)
  if src < 0L || dst < 0L {
    steps.push("invalid source or destination address")
    return path_result(
      "no-route", from_ip, to_ip, proto, dport, devices, visited, hops, steps,
    )
  }
  // Pick the starting device. A device owning the source address
  // originates the packet; otherwise the host is attached to the
  // unique device whose connected subnet contains the source.
  let mut start = -1
  let owners = devices_owning(devices, from_ip)
  if owners.length() == 1 {
    start = owners[0]
    steps.push(
      "source " + from_ip + " is an address of " + devices[start].name +
      "; the packet originates there",
    )
  } else if owners.length() > 1 {
    steps.push(
      "source " + from_ip + " is configured on " +
      device_names(devices, owners) +
      "; duplicate address across devices, start is ambiguous",
    )
    return path_result(
      "ambiguous-start", from_ip, to_ip, proto, dport, devices, visited,
      hops, steps,
    )
  } else {
    let attached = devices_with_subnet(devices, src)
    if attached.length() == 1 {
      start = attached[0]
      steps.push(
        "source " + from_ip + " is on a connected subnet of " +
        devices[start].name + "; the packet enters there",
      )
    } else if attached.length() == 0 {
      steps.push(
        "no supplied device has " + from_ip +
        " on a connected subnet; supply the first-hop device's config",
      )
      return path_result(
        "no-ingress", from_ip, to_ip, proto, dport, devices, visited,
        hops, steps,
      )
    } else {
      steps.push(
        "source " + from_ip + " is on connected subnets of " +
        device_names(devices, attached) +
        "; which gateway the host uses is not in these configs",
      )
      return path_result(
        "ambiguous-start", from_ip, to_ip, proto, dport, devices, visited,
        hops, steps,
      )
    }
  }
  // Full tables up front: connected+static plus the OSPF/BGP routes
  // these configs would learn from each other (`dynamic.mbt`).
  let tables = build_device_tables(devices)
  let mut current = start
  let mut ingress = ""
  while true {
    if visited.contains(current) {
      steps.push(
        "forwarding revisits " + devices[current].name +
        "; the path loops (" + visited_names(devices, visited) + " -> " +
        devices[current].name + ")",
      )
      return path_result(
        "loop", from_ip, to_ip, proto, dport, devices, visited, hops, steps,
      )
    }
    if visited.length() >= 32 {
      steps.push("path exceeds 32 devices; giving up")
      return path_result(
        "loop", from_ip, to_ip, proto, dport, devices, visited, hops, steps,
      )
    }
    visited.push(current)
    let device = devices[current]
    let result = simulate_reach_with_table(
      device.cfg, tables[current], from_ip, to_ip, proto, dport, ingress,
    )
    hops.push({
      device: device.name,
      ingress_interface: ingress,
      egress_interface: result.egress_interface,
      nexthop: result.nexthop,
      verdict: result.verdict,
      steps: result.steps,
    })
    if result.verdict != "reachable" {
      steps.push(
        device.name + ": " + result.verdict +
        "; the packet dies on this device",
      )
      return path_result(
        result.verdict, from_ip, to_ip, proto, dport, devices, visited,
        hops, steps,
      )
    }
    if result.nexthop == "" {
      steps.push(
        device.name + ": destination is directly connected or local " +
        "via " + result.egress_interface + "; delivered",
      )
      return path_result(
        "delivered", from_ip, to_ip, proto, dport, devices, visited, hops,
        steps,
      )
    }
    // Hand off to the device owning the next-hop address.
    let next_owners = devices_owning(devices, result.nexthop)
    if next_owners.length() == 0 {
      steps.push(
        device.name + " forwards to next hop " + result.nexthop +
        ", which no supplied device owns; the path leaves the " +
        "modelled topology here (supply that device's config to " +
        "continue, or this is an outside gateway)",
      )
      return path_result(
        "unknown-nexthop", from_ip, to_ip, proto, dport, devices, visited,
        hops, steps,
      )
    }
    if next_owners.length() > 1 {
      steps.push(
        "next hop " + result.nexthop + " is configured on " +
        device_names(devices, next_owners) +
        "; duplicate address across devices, handoff is ambiguous",
      )
      return path_result(
        "ambiguous-nexthop", from_ip, to_ip, proto, dport, devices,
        visited, hops, steps,
      )
    }
    let next = next_owners[0]
    if next == current {
      steps.push(
        device.name + " forwards to its own address " + result.nexthop +
        "; the path loops on one device",
      )
      return path_result(
        "loop", from_ip, to_ip, proto, dport, devices, visited, hops, steps,
      )
    }
    let next_ingress = interface_owning(devices[next].cfg, result.nexthop)
    // Link consistency: the receiving interface's subnet, under its
    // own mask, should contain the sending interface's address.
    // Asymmetric masks still forward in this model, but they break
    // return traffic and ARP assumptions on a real link, so flag it.
    let egress_ip = interface_ip(device.cfg, result.egress_interface)
    if egress_ip != "" &&
      !interface_subnet_contains(
        devices[next].cfg, next_ingress, parse_ipv4(egress_ip),
      ) {
      steps.push(
        "warning: link mask mismatch — " + devices[next].name + " " +
        next_ingress + " (" + result.nexthop +
        ") does not consider sender " + egress_ip +
        " on-link under its mask; return traffic may fail",
      )
    }
    steps.push(
      device.name + " -> " + devices[next].name + " via next hop " +
      result.nexthop + " (enters on " + next_ingress + ")",
    )
    current = next
    ingress = next_ingress
  }
  // Unreachable: every loop iteration returns or hands off, and
  // handoffs are bounded by the visited/32-device checks above.
  path_result(
    "loop", from_ip, to_ip, proto, dport, devices, visited, hops, steps,
  )
}

///|
fn path_result(
  verdict : String,
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
  devices : Array[DeviceCfg],
  visited : Array[Int],
  hops : Array[PathHop],
  steps : Array[String],
) -> PathResult {
  let names : Array[String] = []
  for index in visited {
    names.push(devices[index].name)
  }
  {
    verdict,
    from_ip,
    to_ip,
    proto,
    dport,
    devices: names,
    hops,
    steps,
  }
}

///|
/// Indices of devices with an up interface owning `ip`.
fn devices_owning(devices : Array[DeviceCfg], ip : String) -> Array[Int] {
  let out : Array[Int] = []
  for i = 0; i < devices.length(); i = i + 1 {
    if interface_owning(devices[i].cfg, ip) != "" {
      out.push(i)
    }
  }
  out
}

///|
/// Name of the up interface owning `ip`, "" when none does. A
/// shutdown interface owns nothing for forwarding purposes: the
/// neighbour's ARP would go unanswered.
fn interface_owning(cfg : Config, ip : String) -> String {
  for iface in cfg.interfaces {
    if iface.ip == ip && !iface.shutdown {
      return iface.name
    }
  }
  ""
}

///|
fn interface_ip(cfg : Config, name : String) -> String {
  for iface in cfg.interfaces {
    if iface.name == name {
      return iface.ip
    }
  }
  ""
}

///|
fn interface_subnet_contains(
  cfg : Config,
  name : String,
  addr : Int64,
) -> Bool {
  for iface in cfg.interfaces {
    if iface.name == name {
      let mask = parse_ipv4(iface.mask)
      return is_valid_mask(mask) &&
        in_subnet(addr, parse_ipv4(iface.ip), mask)
    }
  }
  false
}

///|
/// Indices of devices with an up interface whose subnet contains
/// `src` (the host-attachment candidates for the first hop).
fn devices_with_subnet(devices : Array[DeviceCfg], src : Int64) -> Array[Int] {
  let out : Array[Int] = []
  for i = 0; i < devices.length(); i = i + 1 {
    let mut attached = false
    for iface in devices[i].cfg.interfaces {
      if iface.ip == "" || iface.shutdown {
        continue
      }
      let mask = parse_ipv4(iface.mask)
      if is_valid_mask(mask) && in_subnet(src, parse_ipv4(iface.ip), mask) {
        attached = true
      }
    }
    if attached {
      out.push(i)
    }
  }
  out
}

///|
fn device_names(devices : Array[DeviceCfg], indices : Array[Int]) -> String {
  let mut out = ""
  for index in indices {
    if out != "" {
      out = out + ", "
    }
    out = out + devices[index].name
  }
  out
}

///|
fn visited_names(devices : Array[DeviceCfg], visited : Array[Int]) -> String {
  device_names(devices, visited)
}

///|
/// Forward + return verification of one flow. One-way delivery is
/// the classic silent failure — the request arrives, the reply has
/// no route back (or is ACL-blocked), and the application just
/// times out — so `path --return` simulates both directions and
/// also reports whether they traverse the same devices in reverse
/// order (asymmetric paths break stateful middleboxes even when
/// both directions individually deliver).
pub(all) struct BidirectionalPathResult {
  // delivered | <forward verdict> | return-<return verdict>
  verdict : String
  forward : PathResult
  return_path : PathResult
  symmetric : Bool // both delivered via reverse-order device chains
  steps : Array[String] // bidirectional-level explanations
}

///|
/// Simulate `from_ip -> to_ip` and the reply flow `to_ip -> from_ip`.
/// The reply keeps the protocol but has no destination port: it is
/// addressed to the sender's ephemeral source port, which the
/// configs do not determine. Port-pinned ACL entries therefore do
/// not match the reply in this model — an ACL that only permits
/// e.g. `tcp any any eq 443` really does block the reply unless a
/// reflexive/established mechanism (not modelled) lets it through.
pub fn simulate_bidirectional_path(
  devices : Array[DeviceCfg],
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
) -> BidirectionalPathResult {
  let forward = simulate_path(devices, from_ip, to_ip, proto, dport)
  let return_path = simulate_path(devices, to_ip, from_ip, proto, -1)
  let steps : Array[String] = []
  steps.push(
    "return flow: " + to_ip + " -> " + from_ip + " proto " + proto +
    " (destination port is the sender's ephemeral port, unspecified; " +
    "port-pinned ACL entries do not match it)",
  )
  let mut symmetric = false
  let verdict = if forward.verdict != "delivered" {
    steps.push(
      "forward path is " + forward.verdict +
      "; the flow never arrives, so return delivery is moot " +
      "(return verdict on its own: " + return_path.verdict + ")",
    )
    forward.verdict
  } else if return_path.verdict != "delivered" {
    steps.push(
      "forward path delivers but the return path is " +
      return_path.verdict +
      ": one-way connectivity — requests arrive, replies die, " +
      "the application sees timeouts",
    )
    "return-" + return_path.verdict
  } else {
    symmetric = chains_mirror(forward.devices, return_path.devices)
    if symmetric {
      steps.push(
        "both directions deliver via the same devices in reverse " +
        "order (symmetric path)",
      )
    } else {
      steps.push(
        "warning: asymmetric path — forward via " +
        chain_text(forward.devices) + ", return via " +
        chain_text(return_path.devices) +
        "; both deliver, but stateful middleboxes/firewalls on " +
        "only one direction will drop the flow",
      )
    }
    "delivered"
  }
  { verdict, forward, return_path, symmetric, steps }
}

///|
fn chains_mirror(forward : Array[String], back : Array[String]) -> Bool {
  if forward.length() != back.length() {
    return false
  }
  for i = 0; i < forward.length(); i = i + 1 {
    if forward[i] != back[back.length() - 1 - i] {
      return false
    }
  }
  true
}

///|
fn chain_text(names : Array[String]) -> String {
  let mut out = ""
  for name in names {
    if out != "" {
      out = out + " -> "
    }
    out = out + name
  }
  if out == "" {
    "(no device)"
  } else {
    out
  }
}

///|
/// Human-readable multi-device path trace: path-level steps, then
/// each device's own forwarding trace indented under its name.
pub fn render_path_text(result : PathResult) -> String {
  render_path_text_titled(result, "CfgDoctor path: " + result.verdict)
}

///|
fn render_path_text_titled(result : PathResult, title : String) -> String {
  let out = StringBuilder()
  out.write_string(title + "\n")
  out.write_string(
    "  flow: " + result.from_ip + " -> " + result.to_ip + " proto " +
    result.proto,
  )
  if result.dport >= 0 {
    out.write_string(" dport " + result.dport.to_string())
  }
  out.write_string("\n")
  if result.devices.length() > 0 {
    out.write_string("  devices: " + chain_text(result.devices) + "\n")
  }
  for step in result.steps {
    out.write_string("  " + step + "\n")
  }
  for hop in result.hops {
    out.write_string("  [" + hop.device + "] " + hop.verdict + "\n")
    for step in hop.steps {
      out.write_string("    " + step + "\n")
    }
  }
  out.to_string()
}

///|
/// Human-readable bidirectional trace: combined verdict, the
/// bidirectional explanations, then the forward and return traces.
pub fn render_bidirectional_path_text(
  result : BidirectionalPathResult,
) -> String {
  let out = StringBuilder()
  out.write_string("CfgDoctor path (bidirectional): " + result.verdict + "\n")
  for step in result.steps {
    out.write_string("  " + step + "\n")
  }
  out.write_string(
    render_path_text_titled(
      result.forward,
      "  forward: " + result.forward.verdict,
    ),
  )
  out.write_string(
    render_path_text_titled(
      result.return_path,
      "  return: " + result.return_path.verdict,
    ),
  )
  out.to_string()
}

///|
/// Machine-readable path trace (`cfgdoctor.path/v1`) for agents/CI:
/// verdict, visited device chain, path-level steps, and each hop's
/// ingress/egress/next-hop plus its full forwarding trace.
pub fn render_path_json(result : PathResult) -> String {
  "{\n  \"schema\": \"cfgdoctor.path/v1\",\n" +
  path_json_fields(result, result.verdict, "  ", "") + "}\n"
}

///|
/// Bidirectional trace as JSON: the forward trace's fields at top
/// level (so existing `cfgdoctor.path/v1` consumers keep working),
/// with the combined verdict, `forward_verdict`, `symmetric`, and
/// the full return trace nested under `return`.
pub fn render_bidirectional_path_json(
  result : BidirectionalPathResult,
) -> String {
  let extra = ",\n  \"forward_verdict\": \"" +
    json_escape(result.forward.verdict) + "\",\n  \"symmetric\": " +
    result.symmetric.to_string() + ",\n  \"bidirectional_steps\": " +
    json_string_array(result.steps) + ",\n  \"return\": {\n" +
    path_json_fields(
      result.return_path,
      result.return_path.verdict,
      "    ",
      "",
    ) + "  }"
  "{\n  \"schema\": \"cfgdoctor.path/v1\",\n" +
  path_json_fields(result.forward, result.verdict, "  ", extra) + "}\n"
}

///|
/// The fields of one path object (no enclosing braces), each line
/// prefixed with `indent`; `extra` is appended after the hops array
/// (it carries its own leading comma) for the bidirectional form.
fn path_json_fields(
  result : PathResult,
  verdict : String,
  indent : String,
  extra : String,
) -> String {
  let out = StringBuilder()
  out.write_string(
    indent + "\"verdict\": \"" + json_escape(verdict) + "\",\n",
  )
  out.write_string(
    indent + "\"from\": \"" + json_escape(result.from_ip) + "\",\n",
  )
  out.write_string(indent + "\"to\": \"" + json_escape(result.to_ip) + "\",\n")
  out.write_string(
    indent + "\"proto\": \"" + json_escape(result.proto) + "\",\n",
  )
  out.write_string(indent + "\"dport\": " + result.dport.to_string() + ",\n")
  out.write_string(
    indent + "\"devices\": " + json_string_array(result.devices) + ",\n",
  )
  out.write_string(
    indent + "\"steps\": " + json_string_array(result.steps) + ",\n",
  )
  out.write_string(indent + "\"hops\": [")
  let mut first_hop = true
  for hop in result.hops {
    if !first_hop {
      out.write_string(",")
    }
    first_hop = false
    out.write_string("\n" + indent + "  {\n")
    out.write_string(
      indent + "    \"device\": \"" + json_escape(hop.device) + "\",\n",
    )
    out.write_string(
      indent + "    \"ingress_interface\": \"" +
      json_escape(hop.ingress_interface) + "\",\n",
    )
    out.write_string(
      indent + "    \"egress_interface\": \"" +
      json_escape(hop.egress_interface) + "\",\n",
    )
    out.write_string(
      indent + "    \"nexthop\": \"" + json_escape(hop.nexthop) + "\",\n",
    )
    out.write_string(
      indent + "    \"verdict\": \"" + json_escape(hop.verdict) + "\",\n",
    )
    out.write_string(
      indent + "    \"steps\": " + json_string_array(hop.steps) +
      "\n" + indent + "  }",
    )
  }
  if result.hops.length() > 0 {
    out.write_string("\n" + indent)
  }
  out.write_string("]" + extra + "\n")
  out.to_string()
}
