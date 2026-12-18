///|
/// Parser for Cisco IOS-style configuration text.
///
/// The grammar handled here is deliberately the subset that shows up in
/// teaching labs and small-office configs:
///
///   interface <name>
///     ip address <ip> <mask>
///     description <text>
///     ip access-group <acl> in|out
///     shutdown | no shutdown
///   hostname <name>
///   vlan <id>
///   ip route <network> <mask> <nexthop>
///   access-list <name> permit|deny <...>
///   router ospf <pid>
///     router-id <ip>
///     network <network> <wildcard> area <area>
///   router bgp <local-as>
///     bgp router-id <ip>
///     neighbor <ip> remote-as <as>
///     neighbor <ip> update-source <iface>
///     network <network> mask <mask>
///
/// Unknown lines are ignored rather than rejected: a checker should
/// still report what it understands in a config it only partly knows.

///|
pub fn parse_config(text : String) -> Config {
  let cfg = empty_config()
  let mut current_iface = -1 // index into cfg.interfaces, -1 = none
  let mut current_ospf = -1
  let mut current_bgp = -1
  let mut line_no = 0
  for raw in text.split("\n") {
    line_no = line_no + 1
    let tokens = tokenize(raw.to_owned())
    if tokens.length() == 0 {
      continue
    }
    let head = tokens[0]
    if head == "!" || head == "end" {
      current_iface = -1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if head == "hostname" && tokens.length() >= 2 {
      cfg.hostname = tokens[1]
      current_iface = -1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if head == "interface" && tokens.length() >= 2 {
      cfg.interfaces.push({
        name: tokens[1],
        line: line_no,
        ip: "",
        mask: "",
        ip_line: 0,
        shutdown: false,
        shutdown_line: 0,
        description: "",
        acl_in: "",
        acl_in_line: 0,
        acl_out: "",
        acl_out_line: 0,
      })
      current_iface = cfg.interfaces.length() - 1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if head == "vlan" && tokens.length() >= 2 {
      let id = parse_uint(tokens[1])
      if id > 0 {
        cfg.vlans.push({ id, line: line_no })
      }
      current_iface = -1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if
      head == "ip" && tokens.length() >= 5 && tokens[1] == "route" {
      cfg.routes.push({
        network: tokens[2],
        mask: tokens[3],
        nexthop: tokens[4],
        line: line_no,
      })
      current_iface = -1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if head == "access-list" && tokens.length() >= 3 {
      cfg.acl_entries.push({
        acl: tokens[1],
        action: tokens[2],
        rest: join_from(tokens, 3),
        line: line_no,
      })
      current_iface = -1
      current_ospf = -1
      current_bgp = -1
      continue
    }
    if
      head == "router" && tokens.length() >= 3 && tokens[1] == "ospf" {
      cfg.ospf.push({
        process_id: parse_uint(tokens[2]),
        line: line_no,
        router_id: "",
        router_id_line: 0,
        networks: [],
      })
      current_ospf = cfg.ospf.length() - 1
      current_iface = -1
      continue
    }
    if
      head == "router" && tokens.length() >= 3 && tokens[1] == "bgp" {
      cfg.bgp.push({
        local_as: parse_uint(tokens[2]),
        line: line_no,
        router_id: "",
        neighbors: [],
        networks: [],
      })
      current_bgp = cfg.bgp.length() - 1
      current_ospf = -1
      current_iface = -1
      continue
    }
    if current_bgp >= 0 {
      parse_bgp_line(cfg.bgp[current_bgp], tokens, line_no)
      continue
    }
    if current_ospf >= 0 {
      parse_ospf_line(cfg.ospf[current_ospf], tokens, line_no)
      continue
    }
    if current_iface >= 0 {
      parse_interface_line(cfg.interfaces[current_iface], tokens, line_no)
    }
  }
  cfg
}

///|
fn parse_interface_line(
  iface : InterfaceCfg,
  tokens : Array[String],
  line_no : Int,
) -> Unit {
  if tokens[0] == "shutdown" {
    iface.shutdown = true
    iface.shutdown_line = line_no
  } else if tokens[0] == "no" && tokens.length() >= 2 && tokens[1] == "shutdown" {
    iface.shutdown = false
  } else if tokens[0] == "description" {
    iface.description = join_from(tokens, 1)
  } else if
    tokens[0] == "ip" && tokens.length() >= 4 && tokens[1] == "address" {
    iface.ip = tokens[2]
    iface.mask = tokens[3]
    iface.ip_line = line_no
  } else if
    tokens[0] == "ip" && tokens.length() >= 4 && tokens[1] == "access-group" {
    if tokens[3] == "in" {
      iface.acl_in = tokens[2]
      iface.acl_in_line = line_no
    } else if tokens[3] == "out" {
      iface.acl_out = tokens[2]
      iface.acl_out_line = line_no
    }
  }
}

///|
fn parse_ospf_line(
  ospf : OspfCfg,
  tokens : Array[String],
  line_no : Int,
) -> Unit {
  if tokens[0] == "router-id" && tokens.length() >= 2 {
    ospf.router_id = tokens[1]
    ospf.router_id_line = line_no
  } else if
    tokens[0] == "network" && tokens.length() >= 5 && tokens[3] == "area" {
    ospf.networks.push({
      network: tokens[1],
      wildcard: tokens[2],
      area: tokens[4],
      line: line_no,
    })
  }
}

///|
fn bgp_neighbor(bgp : BgpCfg, ip : String, line_no : Int) -> BgpNeighbor {
  for n in bgp.neighbors {
    if n.ip == ip {
      return n
    }
  }
  let created : BgpNeighbor = {
    ip,
    line: line_no,
    remote_as: -1,
    remote_as_line: 0,
    update_source: "",
  }
  bgp.neighbors.push(created)
  created
}

///|
fn parse_bgp_line(
  bgp : BgpCfg,
  tokens : Array[String],
  line_no : Int,
) -> Unit {
  if
    tokens[0] == "bgp" && tokens.length() >= 3 && tokens[1] == "router-id" {
    bgp.router_id = tokens[2]
  } else if tokens[0] == "neighbor" && tokens.length() >= 2 {
    let n = bgp_neighbor(bgp, tokens[1], line_no)
    if tokens.length() >= 4 && tokens[2] == "remote-as" {
      n.remote_as = parse_uint(tokens[3])
      n.remote_as_line = line_no
    } else if tokens.length() >= 4 && tokens[2] == "update-source" {
      n.update_source = tokens[3]
    }
  } else if tokens[0] == "network" && tokens.length() >= 2 {
    // `network <addr> [mask <mask>]`: keep the mask when present —
    // origination requires an exact prefix match in the RIB, so the
    // mask decides which prefix is advertised.
    if tokens.length() >= 4 && tokens[2] == "mask" {
      bgp.networks.push(tokens[1] + " " + tokens[3])
    } else {
      bgp.networks.push(tokens[1])
    }
  }
}
