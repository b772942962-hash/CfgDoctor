///|
/// CfgDoctor: static checker for Cisco IOS-style network configs.
///
/// Pipeline: parse_config (text -> Config) -> check_config
/// (Config -> Array[Issue]) -> render_text / render_json.
/// diagnose_text and diagnose_json run the whole pipeline.
