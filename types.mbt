///|
/// Core data model for a parsed network configuration.
/// Every element keeps the 1-based source line it came from so that
/// diagnostics can point back into the original text.

///|
pub struct InterfaceCfg {
  name : String
  line : Int
  mut ip : String
  mut mask : String
  mut ip_line : Int
  mut shutdown : Bool
  mut shutdown_line : Int
  mut description : String
  mut acl_in : String
  mut acl_in_line : Int
  mut acl_out : String
  mut acl_out_line : Int
}

///|
pub struct RouteCfg {
  network : String
  mask : String
  nexthop : String
  line : Int
}

///|
pub struct AclEntry {
  acl : String
  action : String // "permit" or "deny"
  rest : String // everything after the action, space-joined
  line : Int
}

///|
pub struct VlanCfg {
  id : Int
  line : Int
}

///|
pub struct OspfNetwork {
  network : String
  wildcard : String
  area : String
  line : Int
}

///|
pub struct OspfCfg {
  process_id : Int
  line : Int
  mut router_id : String
  mut router_id_line : Int
  networks : Array[OspfNetwork]
}

///|
pub struct BgpNeighbor {
  ip : String
  line : Int
  mut remote_as : Int
  mut remote_as_line : Int
  mut update_source : String
}

///|
pub struct BgpCfg {
  local_as : Int
  line : Int
  mut router_id : String
  neighbors : Array[BgpNeighbor]
  networks : Array[String]
}

///|
pub struct Config {
  mut hostname : String
  interfaces : Array[InterfaceCfg]
  routes : Array[RouteCfg]
  acl_entries : Array[AclEntry]
  vlans : Array[VlanCfg]
  ospf : Array[OspfCfg]
  bgp : Array[BgpCfg]
}

///|
pub struct Issue {
  rule : String
  severity : String // "error" or "warning"
  line : Int
  message : String
  fix : String
}

///|
pub fn empty_config() -> Config {
  { hostname: "", interfaces: [], routes: [], acl_entries: [], vlans: [], ospf: [], bgp: [] }
}
