///|
/// CfgDoctor CLI entry point.
///
///   moon run cmd/main --target native -- <config-file>
///   moon run cmd/main --target native -- --json <config-file>
///   moon run cmd/main --target native -- --help
///
/// With no file argument it diagnoses a built-in broken sample so the
/// tool can be tried end-to-end with zero setup; --clean switches to
/// the built-in clean sample.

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
  let argv = @env.args()
  let args : Array[String] = []
  // argv[0] is the executable prefix, not a user argument.
  for i = 1; i < argv.length(); i = i + 1 {
    args.push(argv[i])
  }
  let opts = @CfgDoctor.parse_args(args)
  if opts.help {
    println(@CfgDoctor.usage_text())
    return
  }
  if opts.error != "" {
    println("cfgdoctor: " + opts.error)
    println(@CfgDoctor.usage_text())
    @env.exit(2)
  }
  // Validated by parse_args; cannot fail here.
  let (rule_cfg, _) = @CfgDoctor.parse_rule_config(
    opts.disable_specs,
    opts.only_specs,
    opts.severity_specs,
  )
  if opts.command == "reach" {
    let text = read_or_exit(opts.paths[0])
    let result = @CfgDoctor.simulate_reach(
      @CfgDoctor.parse_config(text),
      opts.from_ip,
      opts.to_ip,
      opts.proto,
      opts.dport,
    )
    if opts.json {
      println(@CfgDoctor.render_reach_json(result))
    } else {
      println(@CfgDoctor.render_reach_text(result))
    }
    // 0 = reachable, 1 = blocked-by-acl / no-route.
    @env.exit(if result.verdict == "reachable" { 0 } else { 1 })
  }
  if opts.command == "path" {
    let devices : Array[@CfgDoctor.DeviceCfg] = []
    for path in opts.paths {
      let cfg = @CfgDoctor.parse_config(read_or_exit(path))
      // Hostname names the device in the trace; fall back to the
      // file path when the config has none.
      let name = if cfg.hostname != "" { cfg.hostname } else { path }
      devices.push({ name, cfg })
    }
    if opts.return_path {
      let both = @CfgDoctor.simulate_bidirectional_path(
        devices,
        opts.from_ip,
        opts.to_ip,
        opts.proto,
        opts.dport,
      )
      if opts.json {
        println(@CfgDoctor.render_bidirectional_path_json(both))
      } else {
        println(@CfgDoctor.render_bidirectional_path_text(both))
      }
      // 0 only when both directions deliver; a return-<verdict>
      // one-way path exits 1 like any other non-delivery.
      @env.exit(if both.verdict == "delivered" { 0 } else { 1 })
    }
    let result = @CfgDoctor.simulate_path(
      devices,
      opts.from_ip,
      opts.to_ip,
      opts.proto,
      opts.dport,
    )
    if opts.json {
      println(@CfgDoctor.render_path_json(result))
    } else {
      println(@CfgDoctor.render_path_text(result))
    }
    // 0 = delivered, 1 = blocked / unroutable / ambiguous / loop.
    @env.exit(if result.verdict == "delivered" { 0 } else { 1 })
  }
  if opts.command == "topology" {
    let devices : Array[@CfgDoctor.DeviceCfg] = []
    for path in opts.paths {
      let cfg = @CfgDoctor.parse_config(read_or_exit(path))
      let name = if cfg.hostname != "" { cfg.hostname } else { path }
      devices.push({ name, cfg })
    }
    let findings = @CfgDoctor.check_topology_with(devices, rule_cfg)
    if opts.json {
      println(@CfgDoctor.render_topology_json(devices, findings))
    } else {
      println(@CfgDoctor.render_topology_text(devices, findings))
    }
    // 1 = error-severity cross-device finding, 0 = consistent.
    @env.exit(@CfgDoctor.topology_exit_code(findings))
  }
  if opts.command == "topodiff" {
    let before = read_snapshot(opts.paths[0])
    let after = read_snapshot(opts.paths[1])
    let flows : Array[@CfgDoctor.FlowSpec] = []
    for spec in opts.flows {
      match @CfgDoctor.parse_flow_spec(spec) {
        Some(flow) => flows.push(flow)
        None => () // parse_args already rejected invalid specs
      }
    }
    let diff = @CfgDoctor.diff_topologies_with(before, after, flows, rule_cfg)
    if opts.json {
      println(@CfgDoctor.render_topodiff_json(diff, opts.paths[0], opts.paths[1]))
    } else {
      println(@CfgDoctor.render_topodiff_text(diff, opts.paths[0], opts.paths[1]))
    }
    // 1 = regression (new error issue or lost flow), 0 = safe change.
    @env.exit(@CfgDoctor.topodiff_exit_code(diff))
  }
  if opts.command == "resilience" {
    let devices : Array[@CfgDoctor.DeviceCfg] = []
    for path in opts.paths {
      let cfg = @CfgDoctor.parse_config(read_or_exit(path))
      let name = if cfg.hostname != "" { cfg.hostname } else { path }
      devices.push({ name, cfg })
    }
    let flows : Array[@CfgDoctor.FlowSpec] = []
    for spec in opts.flows {
      match @CfgDoctor.parse_flow_spec(spec) {
        Some(flow) => flows.push(flow)
        None => () // parse_args already rejected invalid specs
      }
    }
    let report = @CfgDoctor.check_resilience_with(devices, flows, opts.sweep_devices)
    if opts.json {
      println(@CfgDoctor.render_resilience_json(report))
    } else {
      println(@CfgDoctor.render_resilience_text(report))
    }
    // 1 = a single link failure loses a delivered flow.
    @env.exit(@CfgDoctor.resilience_exit_code(report))
  }
  if opts.command == "diff" {
    let old_cfg = @CfgDoctor.parse_config(read_or_exit(opts.paths[0]))
    let new_cfg = @CfgDoctor.parse_config(read_or_exit(opts.paths[1]))
    let flows : Array[@CfgDoctor.FlowSpec] = []
    for spec in opts.flows {
      match @CfgDoctor.parse_flow_spec(spec) {
        Some(flow) => flows.push(flow)
        None => () // parse_args already rejected invalid specs
      }
    }
    let diff = @CfgDoctor.diff_configs_with(old_cfg, new_cfg, flows, rule_cfg)
    if opts.json {
      println(@CfgDoctor.render_diff_json(diff, opts.paths[0], opts.paths[1]))
    } else {
      println(@CfgDoctor.render_diff_text(diff, opts.paths[0], opts.paths[1]))
    }
    // 1 = regression (new error issue or lost flow), 0 = safe change.
    @env.exit(@CfgDoctor.diff_exit_code(diff))
  }
  // Expand directories into their config files (sorted for stable
  // output); plain files pass through in argument order.
  let files : Array[String] = []
  for path in opts.paths {
    let is_dir = try @fs.is_dir(path) catch { _ => false }
    if is_dir {
      let entries = try @fs.read_dir(path) catch {
        _ => {
          println("cfgdoctor: cannot read directory: " + path)
          @env.exit(2)
        }
      }
      let names : Array[String] = []
      for entry in entries {
        if @CfgDoctor.is_config_filename(entry) {
          names.push(entry)
        }
      }
      sort_strings(names)
      let prefix = if path.has_suffix("/") { path } else { path + "/" }
      for name in names {
        files.push(prefix + name)
      }
    } else {
      files.push(path)
    }
  }
  if files.length() == 0 && opts.paths.length() > 0 {
    println("cfgdoctor: no config files found in given path(s)")
    @env.exit(2)
  }
  if opts.fix {
    let mut text = broken_sample
    if opts.clean {
      text = clean_sample
    } else if files.length() == 1 {
      text = read_or_exit(files[0])
    }
    let fixed = @CfgDoctor.fix_config_with(text, rule_cfg)
    println(fixed)
    // Exit code reflects what remains after automatic repair.
    let remaining = @CfgDoctor.apply_rule_config(
      @CfgDoctor.check_config(@CfgDoctor.parse_config(fixed)),
      rule_cfg,
    )
    @env.exit(@CfgDoctor.exit_code_for(remaining))
  }
  if files.length() == 0 {
    let text = if opts.clean { clean_sample } else { broken_sample }
    let issues = @CfgDoctor.apply_rule_config(
      @CfgDoctor.check_config(@CfgDoctor.parse_config(text)),
      rule_cfg,
    )
    if opts.agent {
      println(@CfgDoctor.render_agent_json_with_config(issues, "", rule_cfg))
    } else if opts.json {
      println(@CfgDoctor.render_json(issues))
    } else {
      println(@CfgDoctor.render_text(issues))
    }
    @env.exit(@CfgDoctor.exit_code_for(issues))
  }
  let reports : Array[@CfgDoctor.FileIssues] = []
  let mut worst = 0
  for file in files {
    let text = read_or_exit(file)
    let issues = @CfgDoctor.apply_rule_config(
      @CfgDoctor.check_config(@CfgDoctor.parse_config(text)),
      rule_cfg,
    )
    if @CfgDoctor.exit_code_for(issues) > worst {
      worst = @CfgDoctor.exit_code_for(issues)
    }
    reports.push({ file, issues })
  }
  if opts.agent {
    println(
      @CfgDoctor.render_agent_json_with_config(
        reports[0].issues,
        reports[0].file,
        rule_cfg,
      ),
    )
  } else if opts.json {
    if reports.length() == 1 {
      println(@CfgDoctor.render_json(reports[0].issues))
    } else {
      println(@CfgDoctor.render_json_multi(reports))
    }
  } else if reports.length() == 1 {
    println(@CfgDoctor.render_text(reports[0].issues))
  } else {
    println(@CfgDoctor.render_text_multi(reports))
  }
  // Exit codes: 0 = no errors, 1 = error-severity issues found,
  // 2 = usage error / unreadable input (handled above).
  @env.exit(worst)
}

///|
///|
/// One topology snapshot for topodiff: a directory expands to its
/// config files (sorted, so device order is stable), a plain file
/// is a one-device snapshot. Devices are named by hostname, falling
/// back to the file path, matching `path`/`topology`.
fn read_snapshot(path : String) -> Array[@CfgDoctor.DeviceCfg] {
  let files : Array[String] = []
  let is_dir = try @fs.is_dir(path) catch { _ => false }
  if is_dir {
    let entries = try @fs.read_dir(path) catch {
      _ => {
        println("cfgdoctor: cannot read directory: " + path)
        @env.exit(2)
      }
    }
    let names : Array[String] = []
    for entry in entries {
      if @CfgDoctor.is_config_filename(entry) {
        names.push(entry)
      }
    }
    sort_strings(names)
    let prefix = if path.has_suffix("/") { path } else { path + "/" }
    for name in names {
      files.push(prefix + name)
    }
    if files.length() == 0 {
      println("cfgdoctor: no config files found in directory: " + path)
      @env.exit(2)
    }
  } else {
    files.push(path)
  }
  let devices : Array[@CfgDoctor.DeviceCfg] = []
  for file in files {
    let cfg = @CfgDoctor.parse_config(read_or_exit(file))
    let name = if cfg.hostname != "" { cfg.hostname } else { file }
    devices.push({ name, cfg })
  }
  devices
}

///|
fn read_or_exit(path : String) -> String {
  try @fs.read_file_to_string(path) catch {
    _ => {
      println("cfgdoctor: cannot read file: " + path)
      @env.exit(2)
    }
  }
}

///|
fn sort_strings(items : Array[String]) -> Unit {
  for i = 1; i < items.length(); i = i + 1 {
    let mut j = i
    while j > 0 && items[j] < items[j - 1] {
      let tmp = items[j]
      items[j] = items[j - 1]
      items[j - 1] = tmp
      j = j - 1
    }
  }
}
