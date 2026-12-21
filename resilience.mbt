///|
/// Single-link failure resilience: which links are single points
/// of failure for traffic that works today?
///
/// `path` answers "does this flow get through now?" and
/// `topodiff` answers "did this change break a flow?". Neither
/// answers the design question a redundant topology is built
/// for: if one link dies, does routing reconverge around it, or
/// was the redundancy only on the diagram? This module sweeps
/// every shared link in the supplied topology: shut both ends,
/// rebuild every device's full table (connected + static + the
/// OSPF/BGP routes the remaining configs would learn from each
/// other, via `simulate_path`), and re-simulate every probe flow
/// that was delivered in the intact topology.
///
/// A flow that still delivers over a different device chain is
/// `rerouted` — the redundancy works. A flow that stops
/// delivering is `lost`, and its link is *critical*: a single
/// point of failure for that traffic. Flows already undelivered
/// in the intact topology are reported in the baseline count but
/// never blamed on a link failure; whether the baseline itself
/// is acceptable is `path`/`diagnose`'s question, not this one.
///
/// With `sweep_devices`, each device is also removed in turn.
/// A device failure inevitably orphans the LANs attached only
/// to it, so those losses are reported separately as
/// `attached_lost` and do not make the device critical; a
/// device is critical only when *transit* traffic between
/// other devices' LANs dies with it — the box was a single
/// point of failure for traffic that was never its own.
///
/// Model boundary: a link is a pair of up interfaces on two
/// devices that are mutually on-link (each address inside the
/// other's subnet). Parallel links between the same pair are
/// distinct failures. Shared-risk groups (same conduit/line
/// card) and reconvergence transients are not modelled; the
/// sweep judges the reconverged steady state the configs
/// describe.

///|
/// One swept link failure and its effect on baseline-delivered
/// probe flows.
pub(all) struct LinkFailure {
  link : String // "R1 GigabitEthernet0/1 <-> R2 GigabitEthernet0/0 (10.0.12.0/30)"
  lost : Array[String] // "flow: verdict (chain)" per lost flow
  rerouted : Array[String] // "flow: old chain => new chain"
  surviving : Int // baseline-delivered flows still delivered
}

///|
/// The full single-link failure sweep over one topology.
pub(all) struct ResilienceReport {
  probes : Int // probe flows simulated on the intact topology
  baseline_delivered : Int // of those, delivered before any failure
  links_total : Int // shared links discovered
  links_tested : Int // of those, swept (capped, see below)
  critical_links : Int // tested links losing >= 1 delivered flow
  worst_lost : Int // most flows lost to any single link
  failures : Array[LinkFailure] // one per tested link, discovery order
  devices_tested : Int // devices swept (0 unless sweep_devices)
  critical_devices : Int // devices whose loss kills transit flows
  device_failures : Array[DeviceFailure] // one per swept device
}

///|
/// One swept device failure. `lost` is transit traffic between
/// other devices' LANs (critical); `attached_lost` is traffic
/// to/from LANs only this device serves — expected when the
/// box dies, reported so the blast radius is visible, but not
/// a redundancy defect by itself.
pub(all) struct DeviceFailure {
  device : String
  lost : Array[String]
  attached_lost : Array[String]
  rerouted : Array[String]
  surviving : Int
}

///|
/// Sweep cap: links x delivered probes simulations. Beyond this
/// many links the report says how many were not tested instead
/// of silently truncating.
let resilience_link_cap : Int = 128

///|
/// Run the sweep. `explicit_flows` empty means auto-derive
/// LAN-to-LAN probes exactly as `topodiff` does (representative
/// host per host subnet, ip + tcp/443, capped at 256).
pub fn check_resilience(
  devices : Array[DeviceCfg],
  explicit_flows : Array[FlowSpec],
) -> ResilienceReport {
  check_resilience_with(devices, explicit_flows, false)
}

///|
/// As `check_resilience`, optionally also sweeping each single
/// device failure (see module docs for the transit/attached
/// split).
pub fn check_resilience_with(
  devices : Array[DeviceCfg],
  explicit_flows : Array[FlowSpec],
  sweep_devices : Bool,
) -> ResilienceReport {
  let flows = if explicit_flows.length() > 0 {
    explicit_flows
  } else {
    auto_topo_probes(devices, devices)
  }
  // Baseline: only flows delivered intact can be lost to a
  // failure; remember each one's chain to spot reroutes.
  let delivered : Array[FlowSpec] = []
  let delivered_chains : Array[String] = []
  for flow in flows {
    let result = simulate_path(
      devices, flow.from_ip, flow.to_ip, flow.proto, flow.dport,
    )
    if result.verdict == "delivered" {
      delivered.push(flow)
      delivered_chains.push(chain_text(result.devices))
    }
  }
  let links = discover_links(devices)
  let failures : Array[LinkFailure] = []
  let mut critical = 0
  let mut worst = 0
  let tested = if links.length() < resilience_link_cap {
    links.length()
  } else {
    resilience_link_cap
  }
  for k = 0; k < tested; k = k + 1 {
    let link = links[k]
    let failed = devices_with_link_down(devices, link)
    let lost : Array[String] = []
    let rerouted : Array[String] = []
    let mut surviving = 0
    for i = 0; i < delivered.length(); i = i + 1 {
      let flow = delivered[i]
      let result = simulate_path(
        failed, flow.from_ip, flow.to_ip, flow.proto, flow.dport,
      )
      if result.verdict != "delivered" {
        lost.push(
          flow_spec_text(flow) + ": " + result.verdict + " (" +
          chain_text(result.devices) + ")",
        )
      } else {
        surviving = surviving + 1
        let chain = chain_text(result.devices)
        if chain != delivered_chains[i] {
          rerouted.push(
            flow_spec_text(flow) + ": " + delivered_chains[i] +
            " => " + chain,
          )
        }
      }
    }
    if lost.length() > 0 {
      critical = critical + 1
    }
    if lost.length() > worst {
      worst = lost.length()
    }
    failures.push({ link: link.label, lost, rerouted, surviving })
  }
  let device_failures : Array[DeviceFailure] = []
  let mut critical_devices = 0
  if sweep_devices {
    for d = 0; d < devices.length(); d = d + 1 {
      let remaining : Array[DeviceCfg] = []
      for k = 0; k < devices.length(); k = k + 1 {
        if k != d {
          remaining.push(devices[k])
        }
      }
      let lost : Array[String] = []
      let attached_lost : Array[String] = []
      let rerouted : Array[String] = []
      let mut surviving = 0
      for i = 0; i < delivered.length(); i = i + 1 {
        let flow = delivered[i]
        let result = simulate_path(
          remaining, flow.from_ip, flow.to_ip, flow.proto, flow.dport,
        )
        if result.verdict != "delivered" {
          let item = flow_spec_text(flow) + ": " + result.verdict +
            " (" + chain_text(result.devices) + ")"
          if endpoint_orphaned(devices, d, flow.from_ip) ||
            endpoint_orphaned(devices, d, flow.to_ip) {
            attached_lost.push(item)
          } else {
            lost.push(item)
          }
        } else {
          surviving = surviving + 1
          let chain = chain_text(result.devices)
          if chain != delivered_chains[i] {
            rerouted.push(
              flow_spec_text(flow) + ": " + delivered_chains[i] +
              " => " + chain,
            )
          }
        }
      }
      if lost.length() > 0 {
        critical_devices = critical_devices + 1
      }
      device_failures.push({
        device: devices[d].name,
        lost,
        attached_lost,
        rerouted,
        surviving,
      })
    }
  }
  {
    probes: flows.length(),
    baseline_delivered: delivered.length(),
    links_total: links.length(),
    links_tested: tested,
    critical_links: critical,
    worst_lost: worst,
    failures,
    devices_tested: device_failures.length(),
    critical_devices,
    device_failures,
  }
}

///|
/// True when `ip` sits in a subnet served by an up interface
/// of device `d` and by no other supplied device: removing `d`
/// orphans that endpoint, so losing its flows is the expected
/// cost of the box dying, not a transit single point of
/// failure. If another device also serves the subnet (dual
/// gateway), the endpoint is not orphaned and a loss counts
/// as critical — the redundancy was supposed to cover it.
fn endpoint_orphaned(
  devices : Array[DeviceCfg],
  d : Int,
  ip_text : String,
) -> Bool {
  let ip = parse_ipv4(ip_text)
  if ip < 0L {
    return false
  }
  let mut served_by_failed = false
  let mut served_by_other = false
  for k = 0; k < devices.length(); k = k + 1 {
    for iface in devices[k].cfg.interfaces {
      if iface.ip == "" || iface.shutdown {
        continue
      }
      let iface_ip = parse_ipv4(iface.ip)
      let mask = parse_ipv4(iface.mask)
      if iface_ip >= 0L && is_valid_mask(mask) &&
        in_subnet(ip, iface_ip, mask) {
        if k == d {
          served_by_failed = true
        } else {
          served_by_other = true
        }
      }
    }
  }
  served_by_failed && !served_by_other
}

///|
/// Exit code: 1 when any single link failure loses a flow that
/// the intact topology delivers, 0 otherwise. A topology with
/// no baseline-delivered probes exits 0 but the report says
/// there was nothing to protect — it does not claim resilience.
pub fn resilience_exit_code(report : ResilienceReport) -> Int {
  if report.critical_links > 0 || report.critical_devices > 0 {
    1
  } else {
    0
  }
}

///|
/// One shared link: endpoint device/interface indices + label.
priv struct SharedLink {
  dev_a : Int
  iface_a : Int
  dev_b : Int
  iface_b : Int
  label : String
}

///|
/// Every pair of up interfaces on two different devices that
/// are mutually on-link. Duplicate addresses (same IP both
/// ends) are a topology error, not a link, and are skipped.
fn discover_links(devices : Array[DeviceCfg]) -> Array[SharedLink] {
  let links : Array[SharedLink] = []
  for i = 0; i < devices.length(); i = i + 1 {
    for j = i + 1; j < devices.length(); j = j + 1 {
      for a = 0; a < devices[i].cfg.interfaces.length(); a = a + 1 {
        let ia = devices[i].cfg.interfaces[a]
        if ia.ip == "" || ia.shutdown {
          continue
        }
        let ip_a = parse_ipv4(ia.ip)
        let mask_a = parse_ipv4(ia.mask)
        if ip_a < 0L || !is_valid_mask(mask_a) {
          continue
        }
        for b = 0; b < devices[j].cfg.interfaces.length(); b = b + 1 {
          let ib = devices[j].cfg.interfaces[b]
          if ib.ip == "" || ib.shutdown || ib.ip == ia.ip {
            continue
          }
          let ip_b = parse_ipv4(ib.ip)
          let mask_b = parse_ipv4(ib.mask)
          if ip_b < 0L || !is_valid_mask(mask_b) {
            continue
          }
          if in_subnet(ip_b, ip_a, mask_a) && in_subnet(ip_a, ip_b, mask_b) {
            let subnet = format_ipv4(ip_a & mask_a) + "/" +
              prefix_len(mask_a).to_string()
            links.push({
              dev_a: i,
              iface_a: a,
              dev_b: j,
              iface_b: b,
              label: devices[i].name + " " + ia.name + " <-> " +
                devices[j].name + " " + ib.name + " (" + subnet + ")",
            })
          }
        }
      }
    }
  }
  links
}

///|
/// A copy of the topology with both ends of `link` shut. Only
/// interfaces are copied (their `shutdown` flag is the one
/// mutation); routes/ACLs/OSPF/BGP are shared read-only, and
/// the caller's configs are never modified.
fn devices_with_link_down(
  devices : Array[DeviceCfg],
  link : SharedLink,
) -> Array[DeviceCfg] {
  let out : Array[DeviceCfg] = []
  for d = 0; d < devices.length(); d = d + 1 {
    let cfg = devices[d].cfg
    let interfaces : Array[InterfaceCfg] = []
    for k = 0; k < cfg.interfaces.length(); k = k + 1 {
      let src = cfg.interfaces[k]
      let down = (d == link.dev_a && k == link.iface_a) ||
        (d == link.dev_b && k == link.iface_b)
      interfaces.push({
        name: src.name,
        line: src.line,
        ip: src.ip,
        mask: src.mask,
        ip_line: src.ip_line,
        shutdown: src.shutdown || down,
        shutdown_line: src.shutdown_line,
        description: src.description,
        acl_in: src.acl_in,
        acl_in_line: src.acl_in_line,
        acl_out: src.acl_out,
        acl_out_line: src.acl_out_line,
      })
    }
    out.push({
      name: devices[d].name,
      cfg: {
        hostname: cfg.hostname,
        interfaces,
        routes: cfg.routes,
        acl_entries: cfg.acl_entries,
        vlans: cfg.vlans,
        ospf: cfg.ospf,
        bgp: cfg.bgp,
      },
    })
  }
  out
}

// ---------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------

///|
/// Human-readable sweep: baseline, then one block per link —
/// critical links name every lost flow and its post-failure
/// verdict; surviving links name the reroutes that saved them.
pub fn render_resilience_text(report : ResilienceReport) -> String {
  let mut out = "CfgDoctor resilience: single-link" +
    (if report.devices_tested > 0 { " and single-device" } else { "" }) +
    " failure sweep\n\n"
  out = out + "Baseline: " + report.baseline_delivered.to_string() +
    " of " + report.probes.to_string() +
    " probe flow(s) delivered in the intact topology\n"
  out = out + "Links: " + report.links_tested.to_string() + " tested"
  if report.links_total > report.links_tested {
    out = out + " of " + report.links_total.to_string() +
      " discovered (cap " + resilience_link_cap.to_string() +
      "; the rest were NOT tested)"
  }
  out = out + "\n"
  if report.devices_tested > 0 {
    out = out + "Devices: " + report.devices_tested.to_string() +
      " tested (attached-LAN losses reported separately; only " +
      "transit losses are critical)\n"
  }
  if report.baseline_delivered == 0 {
    out = out +
      "\nNo baseline-delivered probe flows: nothing to protect, " +
      "so this sweep proves nothing about resilience. Fix the " +
      "intact topology first (diagnose/path).\n"
  }
  if report.links_total == 0 && report.devices_tested == 0 {
    out = out +
      "\nNo shared links discovered (no two devices have mutually " +
      "on-link up interfaces); nothing to sweep.\n"
  }
  for failure in report.failures {
    out = out + "\n"
    if failure.lost.length() > 0 {
      out = out + "[CRITICAL] " + failure.link + ": loses " +
        failure.lost.length().to_string() + " of " +
        report.baseline_delivered.to_string() + " delivered flow(s)\n"
      for item in failure.lost {
        out = out + "  [lost] " + item + "\n"
      }
    } else {
      out = out + "[ok] " + failure.link + ": all " +
        failure.surviving.to_string() + " delivered flow(s) survive\n"
    }
    for item in failure.rerouted {
      out = out + "  [rerouted] " + item + "\n"
    }
  }
  for failure in report.device_failures {
    out = out + "\n"
    if failure.lost.length() > 0 {
      out = out + "[CRITICAL] device " + failure.device +
        ": losing it kills " + failure.lost.length().to_string() +
        " transit flow(s) between other devices' LANs\n"
      for item in failure.lost {
        out = out + "  [lost] " + item + "\n"
      }
    } else {
      out = out + "[ok] device " + failure.device +
        ": no transit flow depends on it (" +
        failure.surviving.to_string() + " delivered flow(s) survive)\n"
    }
    for item in failure.attached_lost {
      out = out + "  [attached-lost] " + item + "\n"
    }
    for item in failure.rerouted {
      out = out + "  [rerouted] " + item + "\n"
    }
  }
  out = out + "\nVerdict: " +
    (if report.critical_links > 0 || report.critical_devices > 0 {
      "NOT RESILIENT (" + report.critical_links.to_string() +
      " critical link(s), " + report.critical_devices.to_string() +
      " critical device(s); worst single link failure loses " +
      report.worst_lost.to_string() + " flow(s))"
    } else if report.baseline_delivered == 0 ||
      (report.links_total == 0 && report.devices_tested == 0) {
      "INCONCLUSIVE (see above)"
    } else {
      "RESILIENT to any single tested link" +
      (if report.devices_tested > 0 { "/device" } else { "" }) +
      " failure"
    }) + "\n"
  out
}

///|
/// Machine-readable sweep (`cfgdoctor.resilience/v1`) for CI
/// gates and agent loops: gate on `summary.critical_links == 0`
/// (and check `baseline_delivered > 0` before believing it).
pub fn render_resilience_json(report : ResilienceReport) -> String {
  let mut out = "{\n"
  out = out + "  \"schema\": \"cfgdoctor.resilience/v1\",\n"
  out = out + "  \"summary\": {\"probes\": " + report.probes.to_string() +
    ", \"baseline_delivered\": " + report.baseline_delivered.to_string() +
    ", \"links_total\": " + report.links_total.to_string() +
    ", \"links_tested\": " + report.links_tested.to_string() +
    ", \"critical_links\": " + report.critical_links.to_string() +
    ", \"worst_lost\": " + report.worst_lost.to_string() +
    ", \"devices_tested\": " + report.devices_tested.to_string() +
    ", \"critical_devices\": " + report.critical_devices.to_string() +
    "},\n"
  out = out + "  \"failures\": ["
  let mut first = true
  for failure in report.failures {
    if !first {
      out = out + ","
    }
    first = false
    out = out + "\n    {\"link\": \"" + json_escape(failure.link) +
      "\", \"critical\": " +
      (if failure.lost.length() > 0 { "true" } else { "false" }) +
      ", \"surviving\": " + failure.surviving.to_string() +
      ", \"lost\": " + string_array_json(failure.lost) +
      ", \"rerouted\": " + string_array_json(failure.rerouted) + "}"
  }
  if report.failures.length() > 0 {
    out = out + "\n  "
  }
  out = out + "],\n  \"device_failures\": ["
  let mut first_device = true
  for failure in report.device_failures {
    if !first_device {
      out = out + ","
    }
    first_device = false
    out = out + "\n    {\"device\": \"" + json_escape(failure.device) +
      "\", \"critical\": " +
      (if failure.lost.length() > 0 { "true" } else { "false" }) +
      ", \"surviving\": " + failure.surviving.to_string() +
      ", \"lost\": " + string_array_json(failure.lost) +
      ", \"attached_lost\": " + string_array_json(failure.attached_lost) +
      ", \"rerouted\": " + string_array_json(failure.rerouted) + "}"
  }
  if report.device_failures.length() > 0 {
    out = out + "\n  "
  }
  out + "]\n}\n"
}
