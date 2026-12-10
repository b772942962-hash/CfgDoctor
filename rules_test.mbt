fn rules_of(text : String) -> Array[String] {
  let issues = @CfgDoctor.check_config(@CfgDoctor.parse_config(text))
  let names : Array[String] = []
  for issue in issues {
    names.push(issue.rule)
  }
  names
}

test "shutdown interface with an address is flagged" {
  let names = rules_of(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
  )
  assert_true(names.contains("shutdown-with-ip"))
  let ok = rules_of(
    "interface Gi0/0\n description x\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
  )
  assert_false(ok.contains("shutdown-with-ip"))
}

test "duplicate ip and invalid mask are flagged" {
  let names = rules_of(
    "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n" +
    "interface Gi0/1\n ip address 10.0.0.1 255.255.0.255\n",
  )
  assert_true(names.contains("duplicate-ip"))
  assert_true(names.contains("invalid-mask"))
}
