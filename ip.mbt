///|
/// IPv4 address and subnet-mask arithmetic.
/// Addresses are kept as Int64 so the full unsigned 32-bit range fits
/// without sign tricks.

///|
/// Parse "a.b.c.d" into a 32-bit value; -1 when malformed.
pub fn parse_ipv4(s : String) -> Int64 {
  let parts = tokenize_dots(s)
  if parts.length() != 4 {
    return -1L
  }
  let mut value : Int64 = 0L
  for p in parts {
    let octet = parse_uint(p)
    if octet < 0 || octet > 255 {
      return -1L
    }
    value = value * 256L + octet.to_int64()
  }
  value
}

///|
fn tokenize_dots(s : String) -> Array[String] {
  let out : Array[String] = []
  for part in s.split(".") {
    out.push(part.to_owned())
  }
  out
}

///|
/// A mask is valid when its 1-bits are contiguous from the top,
/// e.g. 255.255.255.0 is valid, 255.255.0.255 is not.
pub fn is_valid_mask(mask : Int64) -> Bool {
  if mask < 0L {
    return false
  }
  let inverted = 4294967295L - mask
  // inverted must be of the form 2^k - 1
  (inverted & (inverted + 1L)) == 0L
}

///|
/// True when `ip` lies inside the subnet defined by `network`/`mask`.
pub fn in_subnet(ip : Int64, network : Int64, mask : Int64) -> Bool {
  ip >= 0L && network >= 0L && mask >= 0L && (ip & mask) == (network & mask)
}

///|
/// Prefix length of a valid mask, e.g. 255.255.255.0 -> 24.
pub fn prefix_len(mask : Int64) -> Int {
  let mut m = mask
  let mut n = 0
  while m > 0L {
    if (m & 1L) == 1L {
      n = n + 1
    }
    m = m / 2L
  }
  n
}

///|
/// Render a 32-bit value back as "a.b.c.d".
pub fn format_ipv4(value : Int64) -> String {
  let a = value / 16777216L
  let b = value / 65536L % 256L
  let c = value / 256L % 256L
  let d = value % 256L
  a.to_string() + "." + b.to_string() + "." + c.to_string() + "." +
  d.to_string()
}
