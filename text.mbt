///|
/// Small text helpers shared by the parser and the reporters.
/// Kept dependency-free on purpose: the whole tool is pure text in,
/// diagnostics out, so it can run anywhere MoonBit runs.

///|
/// Split a line into whitespace-separated tokens.
pub fn tokenize(line : String) -> Array[String] {
  let out : Array[String] = []
  for part in line.split(" ") {
    let t = part.trim().to_owned()
    if t != "" {
      out.push(t)
    }
  }
  out
}

///|
/// Join tokens from index `start` with single spaces.
pub fn join_from(tokens : Array[String], start : Int) -> String {
  let mut s = ""
  for i = start; i < tokens.length(); i = i + 1 {
    if s != "" {
      s = s + " "
    }
    s = s + tokens[i]
  }
  s
}

///|
/// Parse a non-negative decimal integer; -1 when the text is not one.
pub fn parse_uint(s : String) -> Int {
  if s == "" {
    return -1
  }
  let mut n = 0
  for c in s {
    if c < '0' || c > '9' {
      return -1
    }
    n = n * 10 + (c.to_int() - '0'.to_int())
  }
  n
}

///|
/// Escape a string for embedding in JSON output.
pub fn json_escape(s : String) -> String {
  // StringBuilder: per-character concatenation is quadratic on
  // long messages/file names.
  let out = StringBuilder()
  for c in s {
    if c == '"' {
      out.write_string("\\\"")
    } else if c == '\\' {
      out.write_string("\\\\")
    } else if c == '\n' {
      out.write_string("\\n")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}
