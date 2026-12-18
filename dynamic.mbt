///|
/// Dynamic routing: the routes OSPF and BGP would install, computed
/// from the whole set of supplied configs. Single-device simulation
/// structurally cannot learn these — there is no peer to learn from —
/// so `reach`/`diff` on one config keep using connected+static only,
/// while multi-device `path` builds each device's full table here.
///
/// OSPF model: an adjacency forms on a shared link when both ends are
/// up, each side considers the other on-link, and both run OSPF in
/// the same area on that link (the area `topology.mbt` derives from
/// the most specific network statement). Every OSPF-covered up
/// interface subnet is originated by its device (stub LANs included);
/// SPF is Dijkstra over devices with cost 1 per link — interface
/// cost/bandwidth, passive-interface, stub/NSSA areas, filtering and
/// ECMP are not modelled, and a multi-area device (ABR) transits
/// between its areas. Equal-cost alternatives keep the first found.
///
/// BGP model: a session establishes only when both sides point at
/// each other with matching remote-as (the symmetry `topology`
/// checks). eBGP additionally requires the neighbour address on a
/// directly connected subnet (no ebgp-multihop); iBGP requires the
/// neighbour reachable in the connected+static+OSPF table.
/// Origination follows IOS: a `network` statement advertises only
/// when that exact prefix is already in the local table (connected,
/// static or OSPF; no redistribution of BGP-learned routes).
/// Propagation is path-vector with AS-path loop prevention and iBGP
/// split horizon; eBGP rewrites the next hop to the advertising
/// router, iBGP keeps the original next hop (no next-hop-self), so
/// iBGP routes resolve recursively through the IGP table. Best path
/// is simplified to eBGP-before-iBGP, then shortest AS path — no
/// weight/local-pref/MED/origin modelling.

///|
/// Full routing table per device: connected+static, then OSPF, then
/// BGP. Index-aligned with `devices`.
pub fn build_device_tables(
  devices : Array[DeviceCfg],
) -> Array[Array[RouteEntry]] {
  let tables : Array[Array[RouteEntry]] = []
  for device in devices {
    tables.push(build_routing_table(device.cfg))
  }
  install_ospf_routes(devices, tables)
  install_bgp_routes(devices, tables)
  tables
}

///|
/// One OSPF adjacency: devices `a`/`b` joined by a link where `a_ip`
/// is a's address and `b_ip` is b's, both running the same area.
priv struct OspfLink {
  a : Int
  b : Int
  a_ip : String
  b_ip : String
}

///|
/// A subnet a device originates into OSPF.
priv struct OspfOrigin {
  device : Int
  network : Int64
  mask : Int64
  prefix : Int
  area : String
}

fn install_ospf_routes(
  devices : Array[DeviceCfg],
  tables : Array[Array[RouteEntry]],
) -> Unit {
  let n = devices.length()
  // Adjacencies: mutual on-link + same OSPF area on the link.
  let links : Array[OspfLink] = []
  for i = 0; i < n; i = i + 1 {
    for j = i + 1; j < n; j = j + 1 {
      for a in devices[i].cfg.interfaces {
        for b in devices[j].cfg.interfaces {
          if a.ip == "" || b.ip == "" || a.shutdown || b.shutdown ||
            a.ip == b.ip {
            continue
          }
          let a_ip = parse_ipv4(a.ip)
          let b_ip = parse_ipv4(b.ip)
          let a_mask = parse_ipv4(a.mask)
          let b_mask = parse_ipv4(b.mask)
          if a_ip < 0L || b_ip < 0L || !is_valid_mask(a_mask) ||
            !is_valid_mask(b_mask) {
            continue
          }
          if !in_subnet(b_ip, a_ip, a_mask) ||
            !in_subnet(a_ip, b_ip, b_mask) {
            continue
          }
          let a_area = ospf_area_for(devices[i].cfg, a)
          let b_area = ospf_area_for(devices[j].cfg, b)
          if a_area == "" || a_area != b_area {
            continue
          }
          links.push({ a: i, b: j, a_ip: a.ip, b_ip: b.ip })
        }
      }
    }
  }
  if links.length() == 0 {
    return
  }
  // Originated subnets: every OSPF-covered up interface.
  let origins : Array[OspfOrigin] = []
  for i = 0; i < n; i = i + 1 {
    for iface in devices[i].cfg.interfaces {
      if iface.ip == "" || iface.shutdown {
        continue
      }
      let ip = parse_ipv4(iface.ip)
      let mask = parse_ipv4(iface.mask)
      if ip < 0L || !is_valid_mask(mask) {
        continue
      }
      let area = ospf_area_for(devices[i].cfg, iface)
      if area == "" {
        continue
      }
      origins.push({
        device: i,
        network: ip & mask,
        mask,
        prefix: prefix_len(mask),
        area,
      })
    }
  }
  // SPF from each device; install the best route per foreign prefix.
  for src = 0; src < n; src = src + 1 {
    let dist : Array[Int] = []
    let first_hop : Array[String] = []
    let done : Array[Bool] = []
    for k = 0; k < n; k = k + 1 {
      dist.push(-1)
      first_hop.push("")
      done.push(false)
    }
    dist[src] = 0
    for _round = 0; _round < n; _round = _round + 1 {
      let mut u = -1
      for i = 0; i < n; i = i + 1 {
        if !done[i] && dist[i] >= 0 && (u < 0 || dist[i] < dist[u]) {
          u = i
        }
      }
      if u < 0 {
        break
      }
      done[u] = true
      for link in links {
        let mut v = -1
        let mut far_ip = ""
        if link.a == u {
          v = link.b
          far_ip = link.b_ip
        } else if link.b == u {
          v = link.a
          far_ip = link.a_ip
        }
        if v < 0 || done[v] {
          continue
        }
        let candidate = dist[u] + 1
        if dist[v] < 0 || candidate < dist[v] {
          dist[v] = candidate
          first_hop[v] = if u == src { far_ip } else { first_hop[u] }
        }
      }
    }
    // Best candidate per prefix (lowest cost; first origin wins ties).
    let best : Array[RouteEntry] = []
    for origin in origins {
      if origin.device == src || dist[origin.device] < 0 {
        continue
      }
      let cost = dist[origin.device] + 1
      let entry : RouteEntry = {
        network: origin.network,
        mask: origin.mask,
        prefix: origin.prefix,
        kind: "ospf",
        interface: "",
        nexthop: first_hop[origin.device],
        metric: cost,
        detail: "area " + origin.area + " cost " + cost.to_string(),
        line: ospf_egress_line(
          devices[src].cfg, first_hop[origin.device],
        ),
      }
      let mut replaced = false
      for k = 0; k < best.length(); k = k + 1 {
        if best[k].network == entry.network && best[k].mask == entry.mask {
          if entry.metric < best[k].metric {
            best[k] = entry
          }
          replaced = true
        }
      }
      if !replaced {
        best.push(entry)
      }
    }
    for entry in best {
      tables[src].push(entry)
    }
  }
}

///|
/// Line of the local OSPF network statement covering the interface
/// towards `nexthop` — the local config line that made this device
/// learn the route. 0 when not found.
fn ospf_egress_line(cfg : Config, nexthop : String) -> Int {
  let target = parse_ipv4(nexthop)
  for iface in cfg.interfaces {
    if iface.ip == "" || iface.shutdown {
      continue
    }
    let mask = parse_ipv4(iface.mask)
    if is_valid_mask(mask) && in_subnet(target, parse_ipv4(iface.ip), mask) {
      return ospf_cover_for(cfg, iface).1
    }
  }
  0
}

///|
/// An established BGP session between devices `a` and `b`. `a_addr`
/// is the address of a that b configured as neighbour (and vice
/// versa); `a_line`/`b_line` are the local neighbour lines.
priv struct BgpSession {
  a : Int
  b : Int
  a_addr : String
  b_addr : String
  a_as : Int
  b_as : Int
  ibgp : Bool
  a_line : Int
  b_line : Int
}

///|
/// One BGP path known to a device. `nexthop` "" = locally originated.
/// `from_device` -1 = originated here.
priv struct BgpPath {
  network : Int64
  mask : Int64
  prefix : Int
  nexthop : String
  as_path : Array[Int]
  ibgp : Bool
  from_device : Int
  line : Int
}

fn install_bgp_routes(
  devices : Array[DeviceCfg],
  tables : Array[Array[RouteEntry]],
) -> Unit {
  let n = devices.length()
  let sessions = bgp_sessions(devices, tables)
  if sessions.length() == 0 {
    return
  }
  // Originated paths per device (exact prefix must be in the table).
  let originated : Array[Array[BgpPath]] = []
  for i = 0; i < n; i = i + 1 {
    originated.push(bgp_originated(devices[i].cfg, tables[i]))
  }
  // Path-vector rounds, recomputed from the previous round's best
  // paths (Bellman-Ford style): converges within n rounds and never
  // keeps a stale path a peer has stopped advertising.
  let mut best : Array[Array[BgpPath]] = []
  for i = 0; i < n; i = i + 1 {
    best.push(originated[i])
  }
  for _round = 0; _round < n + 1; _round = _round + 1 {
    let next : Array[Array[BgpPath]] = []
    for i = 0; i < n; i = i + 1 {
      let candidates : Array[BgpPath] = []
      for path in originated[i] {
        candidates.push(path)
      }
      for session in sessions {
        // Receive direction: peer -> i.
        let mut peer = -1
        let mut peer_addr = ""
        let mut peer_as = 0
        let mut my_line = 0
        if session.a == i {
          peer = session.b
          peer_addr = session.b_addr
          peer_as = session.b_as
          my_line = session.a_line
        } else if session.b == i {
          peer = session.a
          peer_addr = session.a_addr
          peer_as = session.a_as
          my_line = session.b_line
        }
        if peer < 0 {
          continue
        }
        for path in best[peer] {
          // iBGP split horizon: never readvertise an iBGP-learned
          // path to another iBGP peer.
          if session.ibgp && path.ibgp {
            continue
          }
          // Do not advertise a path back to the peer it came from.
          if path.from_device == i {
            continue
          }
          let as_path : Array[Int] = []
          if !session.ibgp {
            as_path.push(peer_as)
          }
          for asn in path.as_path {
            as_path.push(asn)
          }
          // AS-path loop prevention.
          if device_has_as(devices[i].cfg, as_path) {
            continue
          }
          let nexthop = if !session.ibgp {
            peer_addr
          } else if path.nexthop == "" {
            peer_addr
          } else {
            path.nexthop
          }
          candidates.push({
            network: path.network,
            mask: path.mask,
            prefix: path.prefix,
            nexthop,
            as_path,
            ibgp: session.ibgp,
            from_device: peer,
            line: my_line,
          })
        }
      }
      next.push(bgp_best_paths(candidates))
    }
    best = next
  }
  // Install learned (non-originated) best paths into the tables.
  for i = 0; i < n; i = i + 1 {
    for path in best[i] {
      if path.from_device < 0 {
        continue
      }
      tables[i].push({
        network: path.network,
        mask: path.mask,
        prefix: path.prefix,
        kind: if path.ibgp { "ibgp" } else { "ebgp" },
        interface: "",
        nexthop: path.nexthop,
        metric: path.as_path.length(),
        detail: as_path_text(path.as_path),
        line: path.line,
      })
    }
  }
}

///|
/// Sessions that would actually establish: mutual neighbour
/// statements with matching remote-as, plus the reachability gate
/// (directly connected for eBGP, in-table for iBGP).
fn bgp_sessions(
  devices : Array[DeviceCfg],
  tables : Array[Array[RouteEntry]],
) -> Array[BgpSession] {
  let sessions : Array[BgpSession] = []
  let n = devices.length()
  for i = 0; i < n; i = i + 1 {
    for bgp in devices[i].cfg.bgp {
      for neighbour in bgp.neighbors {
        if neighbour.remote_as <= 0 {
          continue
        }
        // Unique owner of the neighbour address.
        let mut owner = -1
        let mut owners = 0
        for j = 0; j < n; j = j + 1 {
          if j != i && interface_owning(devices[j].cfg, neighbour.ip) != "" {
            owner = j
            owners = owners + 1
          }
        }
        if owners != 1 {
          continue
        }
        // The peer must run the AS we expect and point back at us.
        for peer_bgp in devices[owner].cfg.bgp {
          if peer_bgp.local_as != neighbour.remote_as {
            continue
          }
          for back in peer_bgp.neighbors {
            if back.remote_as != bgp.local_as ||
              interface_owning(devices[i].cfg, back.ip) == "" {
              continue
            }
            let ibgp = bgp.local_as == peer_bgp.local_as
            if ibgp {
              if lookup_route(tables[i], parse_ipv4(neighbour.ip)) is None ||
                lookup_route(tables[owner], parse_ipv4(back.ip)) is None {
                continue
              }
            } else if !on_connected_subnet(devices[i].cfg, neighbour.ip) ||
              !on_connected_subnet(devices[owner].cfg, back.ip) {
              continue
            }
            // One session per (pair, address pair); the reverse
            // direction is found again from the peer's config.
            let mut duplicate = false
            for existing in sessions {
              if existing.a == i && existing.b == owner &&
                existing.a_addr == back.ip &&
                existing.b_addr == neighbour.ip {
                duplicate = true
              }
              if existing.a == owner && existing.b == i &&
                existing.a_addr == neighbour.ip &&
                existing.b_addr == back.ip {
                duplicate = true
              }
            }
            if !duplicate {
              sessions.push({
                a: i,
                b: owner,
                a_addr: back.ip,
                b_addr: neighbour.ip,
                a_as: bgp.local_as,
                b_as: peer_bgp.local_as,
                ibgp,
                a_line: neighbour.line,
                b_line: back.line,
              })
            }
          }
        }
      }
    }
  }
  sessions
}

///|
/// Paths this device originates: each `network` statement whose
/// exact prefix is in the current table. Without a mask, the
/// longest table prefix with that network address is originated.
fn bgp_originated(
  cfg : Config,
  table : Array[RouteEntry],
) -> Array[BgpPath] {
  let out : Array[BgpPath] = []
  for bgp in cfg.bgp {
    for statement in bgp.networks {
      let parts = tokenize(statement)
      if parts.length() == 0 {
        continue
      }
      let addr = parse_ipv4(parts[0])
      if addr < 0L {
        continue
      }
      let want_mask = if parts.length() >= 2 {
        parse_ipv4(parts[1])
      } else {
        -1L
      }
      let mut chosen : RouteEntry? = None
      for entry in table {
        if entry.kind == "ebgp" || entry.kind == "ibgp" {
          continue
        }
        let matches = if want_mask >= 0L {
          is_valid_mask(want_mask) && entry.mask == want_mask &&
          entry.network == (addr & want_mask)
        } else {
          entry.network == addr
        }
        if !matches {
          continue
        }
        match chosen {
          None => chosen = Some(entry)
          Some(current) =>
            if entry.prefix > current.prefix {
              chosen = Some(entry)
            }
        }
      }
      match chosen {
        None => ()
        Some(entry) => {
          let mut duplicate = false
          for existing in out {
            if existing.network == entry.network &&
              existing.mask == entry.mask {
              duplicate = true
            }
          }
          if !duplicate {
            out.push({
              network: entry.network,
              mask: entry.mask,
              prefix: entry.prefix,
              nexthop: "",
              as_path: [],
              ibgp: false,
              from_device: -1,
              line: bgp.line,
            })
          }
        }
      }
    }
  }
  out
}

///|
/// Best path per prefix: originated/eBGP before iBGP, then shortest
/// AS path, then lowest peer index (deterministic; no ECMP).
fn bgp_best_paths(candidates : Array[BgpPath]) -> Array[BgpPath] {
  let best : Array[BgpPath] = []
  for candidate in candidates {
    let mut replaced = false
    for k = 0; k < best.length(); k = k + 1 {
      if best[k].network == candidate.network &&
        best[k].mask == candidate.mask {
        if bgp_path_better(candidate, best[k]) {
          best[k] = candidate
        }
        replaced = true
      }
    }
    if !replaced {
      best.push(candidate)
    }
  }
  best
}

fn bgp_path_better(candidate : BgpPath, current : BgpPath) -> Bool {
  if candidate.ibgp != current.ibgp {
    return !candidate.ibgp
  }
  if candidate.as_path.length() != current.as_path.length() {
    return candidate.as_path.length() < current.as_path.length()
  }
  candidate.from_device < current.from_device
}

///|
/// True when any AS in `as_path` is one of this device's own —
/// the loop-prevention check.
fn device_has_as(cfg : Config, as_path : Array[Int]) -> Bool {
  for bgp in cfg.bgp {
    if as_path.contains(bgp.local_as) {
      return true
    }
  }
  false
}

fn as_path_text(as_path : Array[Int]) -> String {
  if as_path.length() == 0 {
    return "AS-path empty (originated in this AS)"
  }
  let mut out = "AS"
  for asn in as_path {
    out = out + " " + asn.to_string()
  }
  out
}

///|
/// Is `ip` on one of this device's up connected subnets?
fn on_connected_subnet(cfg : Config, ip : String) -> Bool {
  let target = parse_ipv4(ip)
  if target < 0L {
    return false
  }
  for iface in cfg.interfaces {
    if iface.ip == "" || iface.shutdown {
      continue
    }
    let mask = parse_ipv4(iface.mask)
    if is_valid_mask(mask) && in_subnet(target, parse_ipv4(iface.ip), mask) {
      return true
    }
  }
  false
}
