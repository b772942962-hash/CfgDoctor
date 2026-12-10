///|
/// Command-line argument parsing, kept in the library so it is unit
/// testable without spawning the binary.

///|
pub struct CliOptions {
  paths : Array[String] // config files/directories, [] = built-in sample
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
  "  cfgdoctor [options] [config-file-or-dir ...]\n" +
  "\n" +
  "Arguments:\n" +
  "  config-file-or-dir   IOS-style config file(s) to diagnose;\n" +
  "                       directories are scanned for *.cfg/*.conf/*.txt\n" +
  "                       (omit to diagnose the built-in broken sample)\n" +
  "\n" +
  "Options:\n" +
  "  --json        print the report as JSON (for editors / CI / agents)\n" +
  "  --fix         print the config with automatic repairs applied\n" +
  "                (single file only)\n" +
  "  --clean       diagnose the built-in clean sample\n" +
  "  -h, --help    show this help\n"
}

///|
pub fn parse_args(args : Array[String]) -> CliOptions {
  let paths : Array[String] = []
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
    } else {
      paths.push(arg)
    }
  }
  if paths.length() > 0 && clean {
    error = "--clean cannot be combined with config files"
  }
  if fix && paths.length() > 1 {
    error = "--fix works on a single config file"
  }
  { paths, json, fix, clean, help, error }
}

///|
/// Whether a directory entry looks like a config file worth checking.
pub fn is_config_filename(name : String) -> Bool {
  name.has_suffix(".cfg") || name.has_suffix(".conf") ||
  name.has_suffix(".txt")
}
