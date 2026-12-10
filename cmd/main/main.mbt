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
  let mut text = broken_sample
  if opts.clean {
    text = clean_sample
  } else if opts.path != "" {
    text = try @fs.read_file_to_string(opts.path) catch {
      _ => {
        println("cfgdoctor: cannot read file: " + opts.path)
        @env.exit(2)
      }
    }
  }
  if opts.fix {
    let fixed = @CfgDoctor.fix_config(text)
    println(fixed)
    // Exit code reflects what remains after automatic repair.
    let remaining = @CfgDoctor.check_config(@CfgDoctor.parse_config(fixed))
    @env.exit(@CfgDoctor.exit_code_for(remaining))
  }
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
  if opts.json {
    println(@CfgDoctor.render_json(issues))
  } else {
    println(@CfgDoctor.render_text(issues))
  }
  // Exit codes: 0 = no errors, 1 = error-severity issues found,
  // 2 = usage error / unreadable file (handled above).
  @env.exit(@CfgDoctor.exit_code_for(issues))
}
