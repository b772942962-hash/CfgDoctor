///|
/// Routing table construction and longest-prefix-match lookup.
///
/// This is the step from rule checking to forwarding simulation: the
/// parsed config is turned into the RIB the device would actually use
/// (connected subnets from up interfaces + static routes), and packet
/// destinations are resolved against it the way the forwarding plane
/// would — longest prefix wins, connected beats static on a tie.

///|
pub(all) struct RouteEntry {
  network : Int64 // masked network address
  mask : Int64
  prefix : Int // prefix length, for longest-prefix match
  kind : String // "connected" or "static"
  interface : String // egress interface for connected, "" for static
  nexthop : String // next-hop address for static, "" for connected
  line : Int // config line that installed this route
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
      line: route.line,
    })
  }
  table
}

///|
/// Longest-prefix-match lookup for a destination address.
/// Ties break the way IOS does: connected (AD 0) before static
/// (AD 1), then the earlier config line. None = no route.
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
  if candidate.kind != current.kind {
    return candidate.kind == "connected"
  }
  candidate.line < current.line
}

///|
/// "192.168.1.0/24" style rendering of a route's prefix.
pub fn route_prefix_text(entry : RouteEntry) -> String {
  format_ipv4(entry.network) + "/" + entry.prefix.to_string()
}

///|
/// One-line description: "connected 192.168.1.0/24 via GigabitEthernet0/0"
/// or "static 0.0.0.0/0 via 192.168.1.254".
pub fn describe_route(entry : RouteEntry) -> String {
  if entry.kind == "connected" {
    "connected " + route_prefix_text(entry) + " via " + entry.interface
  } else {
    "static " + route_prefix_text(entry) + " via " + entry.nexthop
  }
}
