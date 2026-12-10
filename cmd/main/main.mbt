///|
/// CfgDoctor CLI demo entry point.
///
///   moon run cmd/main            diagnose the built-in broken sample
///   moon run cmd/main -- --json  same, as JSON
///   moon run cmd/main -- --clean diagnose the built-in clean sample
///
/// The library API (parse_config / check_config / render_text /
/// render_json) is the real interface; this main exists so the tool
/// can be tried end-to-end with zero setup.

///|
let broken_sample : String =
  "hostname R1\n" +
  "interface GigabitEthernet0/0\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  " shutdown\n" +
  "interface GigabitEthernet0/1\n" +
  " description LAN\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  "access-list EDGE deny ip any any\n" +
  "access-list EDGE permit tcp any any eq 443\n" +
  "ip route 0.0.0.0 0.0.0.0 10.9.9.1\n" +
  "vlan 10\n" +
  "vlan 10\n"

///|
let clean_sample : String =
  "hostname R1\n" +
  "interface GigabitEthernet0/0\n" +
  " description uplink\n" +
  " ip address 192.168.1.1 255.255.255.0\n" +
  " ip access-group EDGE in\n" +
  " no shutdown\n" +
  "access-list EDGE permit tcp any any eq 443\n" +
  "access-list EDGE deny ip any any\n" +
  "ip route 0.0.0.0 0.0.0.0 192.168.1.254\n" +
  "vlan 10\n"

///|
fn main {
  let args = @env.args()
  let mut sample = broken_sample
  let mut as_json = false
  for arg in args {
    if arg == "--json" {
      as_json = true
    }
    if arg == "--clean" {
      sample = clean_sample
    }
  }
  if as_json {
    println(@CfgDoctor.diagnose_json(sample))
  } else {
    println(@CfgDoctor.diagnose_text(sample))
  }
}
