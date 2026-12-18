///|
/// Routing table construction and longest-prefix-match lookup.
///
/// This is the step from rule checking to forwarding simulation: the
/// parsed config is turned into the RIB the device would actually use
/// (connected subnets from up interfaces + static routes, plus the
/// OSPF/BGP routes `dynamic.mbt` learns from peer configs), and packet
/// destinations are resolved against it the way the forwarding plane
/// would — longest prefix wins, then administrative distance, then
/// metric.

///|
pub(all) struct RouteEntry {
  network : Int64 // masked network address
  mask : Int64
  prefix : Int // prefix length, for longest-prefix match
  kind : String // "connected" | "static" | "ospf" | "ebgp" | "ibgp"
  interface : String // egress interface for connected, "" otherwise
  nexthop : String // next-hop address, "" for connected
  metric : Int // OSPF cost / BGP AS-path length, 0 for connected/static
  detail : String // "area 0.0.0.0" / "AS 65002 65003", "" otherwise
  line : Int // config line that installed this route
}

///|
/// IOS administrative distances: the tie-breaker between route
/// sources for the same prefix. A static route therefore shadows an
/// OSPF route to the same prefix, and eBGP beats OSPF.
pub fn route_distance(kind : String) -> Int {
  match kind {
    "connected" => 0
    "static" => 1
    "ebgp" => 20
    "ospf" => 110
    "ibgp" => 200
    _ => 255
  }
}

///|
/// Build the routing table from a parsed config. Shutdown interfaces
/// install no connected route (that is what makes a shutdown uplink
/// black-hole traffic even though the address is configured), and
/// malformed addresses/masks are skipped — the rule checker reports
/// those separately.
pub fn build_routing_table(cfg : Config) -> Array[RouteEntry] {
  let table : Array[RouteEntry] = []
  for iface in cfg.interfaces {
    if iface.ip == "" || iface.shutdown {
      continue
    }
    let ip = parse_ipv4(iface.ip)
    let mask = parse_ipv4(iface.mask)
    if ip < 0L || !is_valid_mask(mask) {
      continue
    }
    table.push({
      network: ip & mask,
      mask,
      prefix: prefix_len(mask),
      kind: "connected",
      interface: iface.name,
      nexthop: "",
      metric: 0,
      detail: "",
      line: iface.ip_line,
    })
  }
  for route in cfg.routes {
    let network = parse_ipv4(route.network)
    let mask = parse_ipv4(route.mask)
    if network < 0L || !is_valid_mask(mask) || parse_ipv4(route.nexthop) < 0L {
      continue
    }
    table.push({
      network: network & mask,
      mask,
      prefix: prefix_len(mask),
      kind: "static",
      interface: "",
      nexthop: route.nexthop,
      metric: 0,
      detail: "",
      line: route.line,
    })
  }
  table
}

///|
/// Longest-prefix-match lookup for a destination address.
/// Ties break the way IOS does: lower administrative distance
/// (connected 0, static 1, eBGP 20, OSPF 110, iBGP 200), then
/// lower metric, then the earlier config line. None = no route.
pub fn lookup_route(
  table : Array[RouteEntry],
  dest : Int64,
) -> RouteEntry? {
  let mut best : RouteEntry? = None
  for entry in table {
    if !in_subnet(dest, entry.network, entry.mask) {
      continue
    }
    match best {
      None => best = Some(entry)
      Some(current) =>
        if route_better(entry, current) {
          best = Some(entry)
        }
    }
  }
  best
}

///|
fn route_better(candidate : RouteEntry, current : RouteEntry) -> Bool {
  if candidate.prefix != current.prefix {
    return candidate.prefix > current.prefix
  }
  let candidate_ad = route_distance(candidate.kind)
  let current_ad = route_distance(current.kind)
  if candidate_ad != current_ad {
    return candidate_ad < current_ad
  }
  if candidate.metric != current.metric {
    return candidate.metric < current.metric
  }
  candidate.line < current.line
}

///|
/// "192.168.1.0/24" style rendering of a route's prefix.
pub fn route_prefix_text(entry : RouteEntry) -> String {
  format_ipv4(entry.network) + "/" + entry.prefix.to_string()
}

///|
/// One-line description: "connected 192.168.1.0/24 via GigabitEthernet0/0",
/// "static 0.0.0.0/0 via 192.168.1.254", "ospf 192.168.3.0/24 via
/// 10.0.12.2 [area 0.0.0.0 cost 2]" or "ebgp 192.168.3.0/24 via
/// 10.0.12.2 [AS 65002]".
pub fn describe_route(entry : RouteEntry) -> String {
  if entry.kind == "connected" {
    "connected " + route_prefix_text(entry) + " via " + entry.interface
  } else if entry.detail != "" {
    entry.kind + " " + route_prefix_text(entry) + " via " + entry.nexthop +
    " [" + entry.detail + "]"
  } else {
    entry.kind + " " + route_prefix_text(entry) + " via " + entry.nexthop
  }
}
