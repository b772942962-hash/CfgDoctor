///|
/// Command-line argument parsing, kept in the library so it is unit
/// testable without spawning the binary.

///|
pub struct CliOptions {
  path : String // config file to diagnose, "" = built-in sample
  json : Bool
  fix : Bool
  clean : Bool // diagnose the built-in clean sample instead
  help : Bool
  error : String // non-empty when the arguments are invalid
}

///|
pub fn usage_text() -> String {
  "CfgDoctor - network configuration checker and repair advisor\n" +
  "\n" +
  "Usage:\n" +
  "  cfgdoctor [options] [config-file]\n" +
  "\n" +
  "Arguments:\n" +
  "  config-file   IOS-style config file to diagnose\n" +
  "                (omit to diagnose the built-in broken sample)\n" +
  "\n" +
  "Options:\n" +
  "  --json        print the report as JSON (for editors / CI / agents)\n" +
  "  --fix         print the config with automatic repairs applied\n" +
  "  --clean       diagnose the built-in clean sample\n" +
  "  -h, --help    show this help\n"
}

///|
pub fn parse_args(args : Array[String]) -> CliOptions {
  let mut path = ""
  let mut json = false
  let mut fix = false
  let mut clean = false
  let mut help = false
  let mut error = ""
  for arg in args {
    if arg == "--json" {
      json = true
    } else if arg == "--fix" {
      fix = true
    } else if arg == "--clean" {
      clean = true
    } else if arg == "-h" || arg == "--help" {
      help = true
    } else if arg.has_prefix("-") {
      error = "unknown option: " + arg
    } else if path != "" {
      error = "expected at most one config file, got extra: " + arg
    } else {
      path = arg
    }
  }
  if path != "" && clean {
    error = "--clean cannot be combined with a config file"
  }
  { path, json, fix, clean, help, error }
}
