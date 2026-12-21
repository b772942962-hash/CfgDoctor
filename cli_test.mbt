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

test "parse_args: reach command with flow options" {
  let opts = @CfgDoctor.parse_args([
    "reach", "examples/reachability.cfg", "--from", "192.168.1.50",
    "--to", "198.51.100.10", "--proto", "tcp", "--dport", "443",
    "--json",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.command, "reach")
  assert_eq(opts.from_ip, "192.168.1.50")
  assert_eq(opts.to_ip, "198.51.100.10")
  assert_eq(opts.proto, "tcp")
  assert_eq(opts.dport, 443)
  assert_true(opts.json)
}

test "parse_args: reach validation" {
  assert_true(
    @CfgDoctor.parse_args(["reach", "a.cfg", "--from", "192.168.1.1"])
    .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "reach", "a.cfg", "--from", "bogus", "--to", "8.8.8.8",
    ]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["a.cfg", "--from", "192.168.1.1"]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "reach", "a.cfg", "--from", "192.168.1.1", "--to", "8.8.8.8",
      "--proto", "sctp",
    ]).error != "",
  )
}

test "parse_args: diff command with repeatable --flow probes" {
  let opts = @CfgDoctor.parse_args([
    "diff", "old.cfg", "new.cfg",
    "--flow", "192.168.1.50>198.51.100.10/tcp/443",
    "--flow", "192.168.1.50>10.20.0.10",
    "--json",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.command, "diff")
  assert_eq(opts.paths.length(), 2)
  assert_eq(opts.flows.length(), 2)
  assert_true(opts.json)
}

test "parse_args: diff validation" {
  assert_true(@CfgDoctor.parse_args(["diff", "only.cfg"]).error != "")
  assert_true(
    @CfgDoctor.parse_args(["diff", "a.cfg", "b.cfg", "--flow", "bogus"])
    .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["a.cfg", "--flow", "192.168.1.1>8.8.8.8"])
    .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["diff", "a.cfg", "b.cfg", "--fix"]).error != "",
  )
}

test "parse_args: path command with several device files" {
  let opts = @CfgDoctor.parse_args([
    "path", "r1.cfg", "r2.cfg", "r3.cfg",
    "--from", "192.168.1.50", "--to", "192.168.3.50",
    "--proto", "tcp", "--dport", "443", "--json",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.command, "path")
  assert_eq(opts.paths.length(), 3)
  assert_true(opts.json)
}

test "parse_args: path validation" {
  assert_true(
    @CfgDoctor.parse_args(["path", "--from", "192.168.1.1", "--to", "8.8.8.8"])
    .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["path", "r1.cfg", "--to", "8.8.8.8"]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "path", "r1.cfg", "r2.cfg", "--from", "192.168.1.1",
      "--to", "8.8.8.8", "--disable", "acl-unbound",
    ]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "path", "r1.cfg", "--from", "192.168.1.1", "--to", "8.8.8.8",
      "--flow", "192.168.1.1>8.8.8.8",
    ]).error != "",
  )
}

test "cli: --return only works with path" {
  let ok = @CfgDoctor.parse_args([
    "path", "r1.cfg", "r2.cfg", "--from", "192.168.1.50", "--to",
    "192.168.3.50", "--return",
  ])
  assert_eq(ok.error, "")
  assert_true(ok.return_path)
  assert_true(
    @CfgDoctor.parse_args([
      "reach", "r1.cfg", "--from", "192.168.1.50", "--to",
      "192.168.3.50", "--return",
    ]).error != "",
  )
  assert_true(@CfgDoctor.parse_args(["r1.cfg", "--return"]).error != "")
}

test "parse_args: topodiff command with --flow probes" {
  let opts = @CfgDoctor.parse_args([
    "topodiff", "before/", "after/",
    "--flow", "192.168.1.50>192.168.3.50/tcp/443", "--json",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.command, "topodiff")
  assert_eq(opts.paths.length(), 2)
  assert_eq(opts.flows.length(), 1)
  assert_true(opts.json)
}

test "parse_args: topodiff validation" {
  assert_true(@CfgDoctor.parse_args(["topodiff", "only/"]).error != "")
  assert_true(
    @CfgDoctor.parse_args(["topodiff", "a/", "b/", "c/"]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["topodiff", "a/", "b/", "--fix"]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["topodiff", "a/", "b/", "--from", "10.0.0.1"])
      .error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["topodiff", "a/", "b/", "--flow", "bogus"])
      .error != "",
  )
  // Rule options apply to topodiff (unlike reach/path).
  assert_eq(
    @CfgDoctor.parse_args([
      "topodiff", "a/", "b/", "--disable", "duplicate-ip",
    ]).error,
    "",
  )
}

test "parse_args: resilience command with --flow probes" {
  let opts = @CfgDoctor.parse_args([
    "resilience", "r1.cfg", "r2.cfg", "r3.cfg",
    "--flow", "192.168.1.50>192.168.2.50/tcp/443", "--json",
  ])
  assert_eq(opts.error, "")
  assert_eq(opts.command, "resilience")
  assert_eq(opts.paths.length(), 3)
  assert_eq(opts.flows.length(), 1)
  assert_true(opts.json)
}

test "parse_args: resilience validation" {
  assert_true(@CfgDoctor.parse_args(["resilience", "only.cfg"]).error != "")
  assert_true(
    @CfgDoctor.parse_args(["resilience", "a.cfg", "b.cfg", "--fix"]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args([
      "resilience", "a.cfg", "b.cfg", "--from", "10.0.0.1",
    ]).error != "",
  )
  assert_true(
    @CfgDoctor.parse_args(["resilience", "a.cfg", "b.cfg", "--flow", "bogus"])
      .error != "",
  )
  // Forwarding simulation like path: rule options are a usage
  // error, not a silent no-op.
  assert_true(
    @CfgDoctor.parse_args([
      "resilience", "a.cfg", "b.cfg", "--disable", "duplicate-ip",
    ]).error != "",
  )
}

test "parse_args: --devices only with resilience" {
  let opts = @CfgDoctor.parse_args([
    "resilience", "a.cfg", "b.cfg", "--devices",
  ])
  assert_eq(opts.error, "")
  assert_true(opts.sweep_devices)
  assert_true(@CfgDoctor.parse_args(["a.cfg", "--devices"]).error != "")
  assert_true(
    @CfgDoctor.parse_args([
      "path", "a.cfg", "--from", "10.0.0.2", "--to", "10.0.0.3",
      "--devices",
    ]).error != "",
  )
}
