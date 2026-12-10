test "parse_args: file path and flags" {
  let opts = @CfgDoctor.parse_args(["--json", "examples/broken.cfg"])
  assert_eq(opts.path, "examples/broken.cfg")
  assert_true(opts.json)
  assert_eq(opts.error, "")
  let help = @CfgDoctor.parse_args(["--help"])
  assert_true(help.help)
}

test "parse_args: invalid combinations are reported" {
  assert_true(@CfgDoctor.parse_args(["--bogus"]).error != "")
  assert_true(@CfgDoctor.parse_args(["a.cfg", "b.cfg"]).error != "")
  assert_true(@CfgDoctor.parse_args(["--clean", "a.cfg"]).error != "")
  assert_eq(@CfgDoctor.parse_args([]).error, "")
}
