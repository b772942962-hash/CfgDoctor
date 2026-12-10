test "text report names the rule, line and fix" {
  let report = @CfgDoctor.diagnose_text(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
  )
  assert_true(report.contains("shutdown-with-ip"))
  assert_true(report.contains("[line 2]"))
  assert_true(report.contains("no shutdown"))
}

test "clean config reports no issues" {
  let report = @CfgDoctor.diagnose_text(
    "interface Gi0/0\n description uplink\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
  )
  assert_eq(report, "CfgDoctor: no issues found.\n")
}
