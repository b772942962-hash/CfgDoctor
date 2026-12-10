test "parse_args: file paths and flags" {
  let opts = @CfgDoctor.parse_args(["--json", "examples/broken.cfg"])
  assert_eq(opts.paths.length(), 1)
  assert_eq(opts.paths[0], "examples/broken.cfg")
  assert_true(opts.json)
  assert_eq(opts.error, "")
  let help = @CfgDoctor.parse_args(["--help"])
  assert_true(help.help)
}

test "parse_args: multiple files and directories are accepted" {
  let opts = @CfgDoctor.parse_args(["a.cfg", "configs/", "b.cfg"])
  assert_eq(opts.paths.length(), 3)
  assert_eq(opts.error, "")
  assert_true(@CfgDoctor.is_config_filename("router.cfg"))
  assert_true(@CfgDoctor.is_config_filename("switch.conf"))
  assert_false(@CfgDoctor.is_config_filename("notes.md"))
}

test "parse_args: invalid combinations are reported" {
  assert_true(@CfgDoctor.parse_args(["--bogus"]).error != "")
  assert_true(@CfgDoctor.parse_args(["--fix", "a.cfg", "b.cfg"]).error != "")
  assert_true(@CfgDoctor.parse_args(["--clean", "a.cfg"]).error != "")
  assert_eq(@CfgDoctor.parse_args([]).error, "")
}
