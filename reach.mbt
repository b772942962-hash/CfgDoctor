///|
/// Reachability simulation: given a source and destination, walk the
/// packet through this device the way the forwarding plane would.
///
///   1. ingress: if the source sits on a connected subnet, that
///      interface's inbound ACL is evaluated first;
///   2. routing: longest-prefix match on the RIB, recursing through
///      static next hops until a connected egress interface is found
///      (or the next hop turns out to be unresolvable / looping);
///   3. egress: the outbound ACL on the egress interface decides.
///
/// Every decision is recorded as a step with the config line that
/// caused it, so the verdict (reachable / blocked-by-acl / no-route)
/// is explainable rather than a bare yes/no.

///|
pub(all) struct ReachResult {
  verdict : String // "reachable" | "blocked-by-acl" | "no-route"
  from_ip : String
  to_ip : String
  proto : String
  dport : Int // -1 = unspecified
  egress_interface : String // "" when none was reached
  nexthop : String // "" for directly connected / local delivery
  steps : Array[String]
}

///|
/// Simulate one flow. `proto` is "ip" (any), "tcp", "udp" or "icmp";
/// `dport` -1 means the flow has no specific destination port.
pub fn simulate_reach(
  cfg : Config,
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
) -> ReachResult {
  simulate_reach_via(cfg, from_ip, to_ip, proto, dport, "")
}

///|
/// Like `simulate_reach`, but the packet is known to arrive on
/// `ingress_interface` (multi-device path simulation: the previous
/// hop forwarded it to one of this device's addresses). That
/// interface's inbound ACL is then evaluated even though the source
/// is not on any of this device's subnets — which is exactly where
/// transit ACLs bite, and what a single-device simulation cannot
/// see. An empty `ingress_interface` means "infer from the source
/// subnet", the single-device behaviour.
pub fn simulate_reach_via(
  cfg : Config,
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
  ingress_interface : String,
) -> ReachResult {
  simulate_reach_with_table(
    cfg, build_routing_table(cfg), from_ip, to_ip, proto, dport,
    ingress_interface,
  )
}

///|
/// Like `simulate_reach_via`, but forwarding uses a caller-supplied
/// routing table — multi-device path simulation passes the full
/// table including OSPF/BGP routes learned from peer configs
/// (`dynamic.mbt`), which a single config cannot determine.
pub fn simulate_reach_with_table(
  cfg : Config,
  table : Array[RouteEntry],
  from_ip : String,
  to_ip : String,
  proto : String,
  dport : Int,
  ingress_interface : String,
) -> ReachResult {
  let steps : Array[String] = []
  let src = parse_ipv4(from_ip)
  let dst = parse_ipv4(to_ip)
  let flow = flow_text(from_ip, to_ip, proto, dport)
  steps.push("flow: " + flow)
  if src < 0L || dst < 0L {
    steps.push("invalid source or destination address")
    return {
      verdict: "no-route",
      from_ip,
      to_ip,
      proto,
      dport,
      egress_interface: "",
      nexthop: "",
      steps,
    }
  }
  // Known transit ingress: evaluate that interface's inbound ACL
  // before anything else, local delivery included (an inbound ACL
  // applies to packets addressed to the device itself too).
  if ingress_interface != "" {
    for iface in cfg.interfaces {
      if iface.name == ingress_interface {
        steps.push(
          "ingress interface " + iface.name +
          " (arrived from previous hop, line " +
          iface.ip_line.to_string() + ")",
        )
        if iface.shutdown {
          steps.push("ingress interface " + iface.name + " is shutdown")
          return {
            verdict: "no-route",
            from_ip,
            to_ip,
            proto,
            dport,
            egress_interface: iface.name,
            nexthop: "",
            steps,
          }
        }
        if iface.acl_in != "" {
          let decision = eval_acl(cfg, iface.acl_in, src, dst, proto, dport)
          steps.push(
            "inbound ACL " + iface.acl_in + " on " + iface.name + ": " +
            decision_text(decision),
          )
          if decision.action == "deny" {
            return {
              verdict: "blocked-by-acl",
              from_ip,
              to_ip,
              proto,
              dport,
              egress_interface: iface.name,
              nexthop: "",
              steps,
            }
          }
        }
        break
      }
    }
  }
  // Local delivery: destination is one of our own addresses.
  for iface in cfg.interfaces {
    if iface.ip == to_ip && !iface.shutdown {
      steps.push(
        "destination is local address of " + iface.name +
        " (line " + iface.ip_line.to_string() + ")",
      )
      return {
        verdict: "reachable",
        from_ip,
        to_ip,
        proto,
        dport,
        egress_interface: iface.name,
        nexthop: "",
        steps,
      }
    }
  }
  // Ingress ACL on the interface whose subnet the source belongs to
  // (skipped when the ingress interface is already known).
  if ingress_interface == "" {
  for iface in cfg.interfaces {
    if iface.ip == "" || iface.shutdown {
      continue
    }
    let mask = parse_ipv4(iface.mask)
    if is_valid_mask(mask) && in_subnet(src, parse_ipv4(iface.ip), mask) {
      steps.push(
        "ingress interface " + iface.name + " (source in " +
        format_ipv4(parse_ipv4(iface.ip) & mask) + "/" +
        prefix_len(mask).to_string() + ", line " +
        iface.ip_line.to_string() + ")",
      )
      if iface.acl_in != "" {
        let decision = eval_acl(cfg, iface.acl_in, src, dst, proto, dport)
        steps.push(
          "inbound ACL " + iface.acl_in + " on " + iface.name + ": " +
          decision_text(decision),
        )
        if decision.action == "deny" {
          return {
            verdict: "blocked-by-acl",
            from_ip,
            to_ip,
            proto,
            dport,
            egress_interface: iface.name,
            nexthop: "",
            steps,
          }
        }
      }
      break
    }
  }
  }
  // Routing with next-hop recursion.
  let mut target = dst
  let mut target_text = to_ip
  let mut nexthop = ""
  let mut egress = ""
  let mut hops = 0
  while true {
    hops = hops + 1
    if hops > 8 {
      steps.push("next-hop recursion loop detected, giving up")
      return {
        verdict: "no-route",
        from_ip,
        to_ip,
        proto,
        dport,
        egress_interface: "",
        nexthop,
        steps,
      }
    }
    match lookup_route(table, target) {
      None => {
        steps.push(
          "no route to " + target_text + " in routing table (" +
          table.length().to_string() + " entries)",
        )
        return {
          verdict: "no-route",
          from_ip,
          to_ip,
          proto,
          dport,
          egress_interface: "",
          nexthop,
          steps,
        }
      }
      Some(entry) => {
        let line_text = if entry.line > 0 {
          " (line " + entry.line.to_string() + ")"
        } else {
          ""
        }
        steps.push(
          "route lookup " + target_text + " -> " + describe_route(entry) +
          line_text,
        )
        if entry.kind == "connected" {
          egress = entry.interface
          break
        }
        nexthop = entry.nexthop
        target = parse_ipv4(entry.nexthop)
        target_text = entry.nexthop
        steps.push("recurse: resolve next hop " + entry.nexthop)
      }
    }
  }
  // Egress ACL.
  for iface in cfg.interfaces {
    if iface.name == egress && iface.acl_out != "" {
      let decision = eval_acl(cfg, iface.acl_out, src, dst, proto, dport)
      steps.push(
        "outbound ACL " + iface.acl_out + " on " + egress + ": " +
        decision_text(decision),
      )
      if decision.action == "deny" {
        return {
          verdict: "blocked-by-acl",
          from_ip,
          to_ip,
          proto,
          dport,
          egress_interface: egress,
          nexthop,
          steps,
        }
      }
    }
  }
  if nexthop == "" {
    steps.push("destination directly connected via " + egress)
  } else {
    steps.push("forward via " + egress + " to next hop " + nexthop)
  }
  {
    verdict: "reachable",
    from_ip,
    to_ip,
    proto,
    dport,
    egress_interface: egress,
    nexthop,
    steps,
  }
}

///|
fn flow_text(from_ip : String, to_ip : String, proto : String, dport : Int) -> String {
  let mut s = from_ip + " -> " + to_ip + " proto " + proto
  if dport >= 0 {
    s = s + " dport " + dport.to_string()
  }
  s
}

///|
/// Outcome of evaluating one ACL against a flow.
pub(all) struct AclDecision {
  action : String // "permit" or "deny"
  line : Int // matching entry line, 0 = implicit deny / undefined ACL
  implicit : Bool
}

///|
fn decision_text(decision : AclDecision) -> String {
  if decision.implicit {
    if decision.line == 0 {
      decision.action + " (implicit deny: no entry matched)"
    } else {
      decision.action + " (line " + decision.line.to_string() + ")"
    }
  } else {
    decision.action + " (line " + decision.line.to_string() + ")"
  }
}

///|
/// First-match ACL evaluation, including the implicit deny at the
/// end. An ACL name with no entries permits nothing (IOS treats an
/// applied-but-empty ACL as deny-all for this simulation; the rule
/// checker flags the undefined reference separately).
pub fn eval_acl(
  cfg : Config,
  acl_name : String,
  src : Int64,
  dst : Int64,
  proto : String,
  dport : Int,
) -> AclDecision {
  for entry in cfg.acl_entries {
    if entry.acl != acl_name {
      continue
    }
    if acl_entry_matches(entry, src, dst, proto, dport) {
      return { action: entry.action, line: entry.line, implicit: false }
    }
  }
  { action: "deny", line: 0, implicit: true }
}

///|
/// Match one ACL entry body:
///   <proto> <src-spec> <dst-spec> [eq <port>]
/// where a spec is "any", "host <ip>" or "<network> <wildcard>".
/// An entry with protocol "ip" matches any flow protocol; a tcp/udp
/// entry only matches flows of that protocol (and port, when the
/// entry pins one and the flow specifies one).
fn acl_entry_matches(
  entry : AclEntry,
  src : Int64,
  dst : Int64,
  proto : String,
  dport : Int,
) -> Bool {
  let tokens = tokenize(entry.rest)
  if tokens.length() < 3 {
    return false
  }
  let entry_proto = tokens[0]
  if entry_proto != "ip" && entry_proto != proto {
    return false
  }
  let src_match = match_addr_spec(tokens, 1, src)
  if src_match < 0 {
    return false
  }
  let dst_index = 1 + src_match
  let dst_match = match_addr_spec(tokens, dst_index, dst)
  if dst_match < 0 {
    return false
  }
  // Optional trailing "eq <port>".
  let tail = dst_index + dst_match
  if tail + 1 < tokens.length() && tokens[tail] == "eq" {
    let port = parse_uint(tokens[tail + 1])
    if dport >= 0 && port != dport {
      return false
    }
    if dport < 0 {
      // Flow port unspecified: a port-pinned entry cannot be
      // assumed to match.
      return false
    }
  }
  true
}

///|
/// Match an address spec starting at tokens[index] against `addr`.
/// Returns tokens consumed (1 or 2), or -1 when it does not match.
fn match_addr_spec(tokens : Array[String], index : Int, addr : Int64) -> Int {
  if index >= tokens.length() {
    return -1
  }
  if tokens[index] == "any" {
    return 1
  }
  if tokens[index] == "host" {
    if index + 1 < tokens.length() && parse_ipv4(tokens[index + 1]) == addr {
      return 2
    }
    return -1
  }
  // <network> <wildcard>: bits where wildcard is 0 must match.
  if index + 1 >= tokens.length() {
    return -1
  }
  let network = parse_ipv4(tokens[index])
  let wildcard = parse_ipv4(tokens[index + 1])
  if network < 0L || wildcard < 0L {
    return -1
  }
  let care = 4294967295L - wildcard
  if (addr & care) == (network & care) {
    2
  } else {
    -1
  }
}

///|
/// Human-readable reachability trace.
pub fn render_reach_text(result : ReachResult) -> String {
  let mut out = "CfgDoctor reachability: " + result.verdict + "\n"
  for step in result.steps {
    out = out + "  " + step + "\n"
  }
  out
}

///|
/// Machine-readable reachability trace for agents/CI.
pub fn render_reach_json(result : ReachResult) -> String {
  let mut steps_json = "["
  let mut first = true
  for step in result.steps {
    if !first {
      steps_json = steps_json + ", "
    }
    first = false
    steps_json = steps_json + "\"" + json_escape(step) + "\""
  }
  steps_json = steps_json + "]"
  "{\n" +
  "  \"verdict\": \"" + result.verdict + "\",\n" +
  "  \"from\": \"" + json_escape(result.from_ip) + "\",\n" +
  "  \"to\": \"" + json_escape(result.to_ip) + "\",\n" +
  "  \"proto\": \"" + json_escape(result.proto) + "\",\n" +
  "  \"dport\": " + result.dport.to_string() + ",\n" +
  "  \"egress_interface\": \"" + json_escape(result.egress_interface) +
  "\",\n" +
  "  \"nexthop\": \"" + json_escape(result.nexthop) + "\",\n" +
  "  \"steps\": " + steps_json + "\n" +
  "}\n"
}
