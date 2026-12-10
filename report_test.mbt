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
    "hostname R1\ninterface Gi0/0\n description uplink\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
  )
  assert_eq(report, "CfgDoctor: no issues found.\n")
}

test "json report is a structured array of issues" {
  let json = @CfgDoctor.diagnose_json(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
  )
  assert_true(json.contains("\"rule\": \"shutdown-with-ip\""))
  assert_true(json.contains("\"line\": 2"))
  assert_eq(@CfgDoctor.diagnose_json("hostname R1\n"), "[]\n")
}

test "exit code is 1 only when an error-severity issue exists" {
  let errors = @CfgDoctor.check_config(@CfgDoctor.parse_config(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
  ))
  assert_eq(@CfgDoctor.exit_code_for(errors), 1)
  // missing-description is warning-only and must not fail CI
  let warnings = @CfgDoctor.check_config(@CfgDoctor.parse_config(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
  ))
  assert_eq(@CfgDoctor.exit_code_for(warnings), 0)
  assert_eq(@CfgDoctor.exit_code_for([]), 0)
}

test "batch reports summarize multiple files" {
  let files : Array[@CfgDoctor.FileIssues] = [
    {
      file: "a.cfg",
      issues: @CfgDoctor.check_config(
        @CfgDoctor.parse_config("interface Gi0/0\n shutdown\n ip address 10.0.0.1 255.255.255.0\n"),
      ),
    },
    { file: "b.cfg", issues: ([] : Array[@CfgDoctor.Issue]) },
  ]
  let text = @CfgDoctor.render_text_multi(files)
  assert_true(text.contains("== a.cfg =="))
  assert_true(text.contains("2 file(s)"))
  let json = @CfgDoctor.render_json_multi(files)
  assert_true(json.contains("\"file\": \"a.cfg\""))
  assert_true(json.contains("\"file\": \"b.cfg\""))
}
