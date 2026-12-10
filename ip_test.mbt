test "parse_ipv4 accepts dotted quads and rejects junk" {
  assert_eq(@CfgDoctor.parse_ipv4("192.168.1.1"), 3232235777L)
  assert_eq(@CfgDoctor.parse_ipv4("0.0.0.0"), 0L)
  assert_eq(@CfgDoctor.parse_ipv4("256.1.1.1"), -1L)
  assert_eq(@CfgDoctor.parse_ipv4("10.0.1"), -1L)
  assert_eq(@CfgDoctor.parse_ipv4("not-an-ip"), -1L)
}

test "is_valid_mask requires contiguous one-bits" {
  assert_true(@CfgDoctor.is_valid_mask(@CfgDoctor.parse_ipv4("255.255.255.0")))
  assert_true(@CfgDoctor.is_valid_mask(@CfgDoctor.parse_ipv4("255.255.255.252")))
  assert_false(@CfgDoctor.is_valid_mask(@CfgDoctor.parse_ipv4("255.255.0.255")))
  assert_false(@CfgDoctor.is_valid_mask(@CfgDoctor.parse_ipv4("255.255.255.1")))
}

test "in_subnet and prefix_len" {
  let mask = @CfgDoctor.parse_ipv4("255.255.255.0")
  assert_true(
    @CfgDoctor.in_subnet(
      @CfgDoctor.parse_ipv4("192.168.1.254"),
      @CfgDoctor.parse_ipv4("192.168.1.1"),
      mask,
    ),
  )
  assert_false(
    @CfgDoctor.in_subnet(
      @CfgDoctor.parse_ipv4("192.168.2.1"),
      @CfgDoctor.parse_ipv4("192.168.1.1"),
      mask,
    ),
  )
  assert_eq(@CfgDoctor.prefix_len(mask), 24)
}
