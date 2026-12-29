// Copyright 2026 AnityaLab
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

///|
fn policy_fixture_sarif() -> String {
  (
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
    #|      "results": [
    #|        { "ruleId": "SEC-001", "level": "error", "message": { "text": "SQL injection" } },
    #|        { "ruleId": "STYLE-01", "level": "warning", "message": { "text": "Long function" } },
    #|        { "ruleId": "INFO-01", "level": "note", "message": { "text": "Consider helper" } },
    #|        {
    #|          "ruleId": "SEC-001",
    #|          "level": "error",
    #|          "message": { "text": "Suppressed test case" },
    #|          "suppressions": [{ "kind": "inSource", "status": "accepted" }]
    #|        }
    #|      ]
    #|    }
    #|  ]
    #|}
  )
}

///|
test "evaluate_policy enforces thresholds, blocked rules, and ignored rules" {
  let report = @sarif_audit.parse_and_validate(policy_fixture_sarif())
  let strict = @sarif_audit.evaluate_policy(
    report,
    @sarif_audit.PolicyConfig::strict(),
  )
  inspect(strict.passed, content="false")
  inspect(strict.active_errors, content="1")
  inspect(strict.active_warnings, content="1")
  inspect(strict.suppressed_count, content="1")

  let blocked_cfg : @sarif_audit.PolicyConfig = {
    ..@sarif_audit.PolicyConfig::standard(),
    max_errors: 5,
    blocked_rules: ["SEC-001"],
  }
  let blocked = @sarif_audit.evaluate_policy(report, blocked_cfg)
  inspect(blocked.passed, content="false")
  debug_inspect(blocked.blocked_hits, content="[\"SEC-001\"]")

  let ignored_cfg : @sarif_audit.PolicyConfig = {
    ..@sarif_audit.PolicyConfig::standard(),
    ignored_rules: ["SEC-001"],
  }
  let passed = @sarif_audit.evaluate_policy(report, ignored_cfg)
  inspect(passed.passed, content="true")
  inspect(passed.active_errors, content="0")
}

///|
test "evaluate_policy supports rule_overrides and fail_on severity floor" {
  let report = @sarif_audit.parse_and_validate(policy_fixture_sarif())
  // Downgrade SEC-001 to note and escalate STYLE-01 to error.
  let overrides : Map[String, @sarif_audit.Severity] = Map([
    ("SEC-001", Note),
    ("STYLE-01", Error),
  ])
  let cfg : @sarif_audit.PolicyConfig = {
    ..@sarif_audit.PolicyConfig::standard(),
    max_errors: 1,
    rule_overrides: overrides,
  }
  let res = @sarif_audit.evaluate_policy(report, cfg)
  inspect(res.passed, content="true")
  inspect(res.active_errors, content="1")
  inspect(res.active_warnings, content="0")
  inspect(res.active_notes, content="2")

  let floor_cfg : @sarif_audit.PolicyConfig = {
    ..@sarif_audit.PolicyConfig::standard(),
    max_errors: 10,
    max_warnings: 10,
    fail_on: Some(Warning),
  }
  let floor_res = @sarif_audit.evaluate_policy(report, floor_cfg)
  inspect(floor_res.passed, content="false")
  inspect(floor_res.reasons.length(), content="1")
}
