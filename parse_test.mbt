test "parse interfaces and vlans with line numbers" {
  let cfg = @CfgDoctor.parse_config(
    "hostname R1\n" +
    "interface GigabitEthernet0/0\n" +
    " description uplink\n" +
    " ip address 192.168.1.1 255.255.255.0\n" +
    " no shutdown\n" +
    "!\n" +
    "interface GigabitEthernet0/1\n" +
    " ip address 10.0.0.1 255.255.255.0\n" +
    " shutdown\n" +
    "vlan 10\n",
  )
  assert_eq(cfg.interfaces.length(), 2)
  assert_eq(cfg.interfaces[0].name, "GigabitEthernet0/0")
  assert_eq(cfg.interfaces[0].ip, "192.168.1.1")
  assert_eq(cfg.interfaces[0].ip_line, 4)
  assert_false(cfg.interfaces[0].shutdown)
  assert_eq(cfg.interfaces[0].description, "uplink")
  assert_true(cfg.interfaces[1].shutdown)
  assert_eq(cfg.vlans.length(), 1)
  assert_eq(cfg.vlans[0].id, 10)
}
