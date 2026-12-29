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
/// Configurable CI policy gate thresholds, severity floors, and rule overrides.
#derive(Eq, @debug.Debug)
pub(all) struct PolicyConfig {
  max_errors : Int32
  max_warnings : Int32
  max_notes : Int32?
  fail_on : Severity?
  fail_on_schema_diagnostics : Bool
  blocked_rules : Array[String]
  ignored_rules : Array[String]
  rule_overrides : Map[String, Severity]
  include_suppressed : Bool
}

///|
/// Strict CI preset: zero errors, zero warnings, schema diagnostics fail.
pub fn PolicyConfig::strict() -> PolicyConfig {
  {
    max_errors: 0,
    max_warnings: 0,
    max_notes: None,
    fail_on: None,
    fail_on_schema_diagnostics: true,
    blocked_rules: [],
    ignored_rules: [],
    rule_overrides: Map([]),
    include_suppressed: false,
  }
}

///|
/// Standard CI preset: zero errors, up to 10 warnings, schema diagnostics fail.
pub fn PolicyConfig::standard() -> PolicyConfig {
  {
    max_errors: 0,
    max_warnings: 10,
    max_notes: None,
    fail_on: None,
    fail_on_schema_diagnostics: true,
    blocked_rules: [],
    ignored_rules: [],
    rule_overrides: Map([]),
    include_suppressed: false,
  }
}

///|
/// Outcome of evaluating a `PolicyConfig` against an `AuditReport` or diff.
#derive(Eq, @debug.Debug)
pub(all) struct GateDecision {
  passed : Bool
  active_errors : Int32
  active_warnings : Int32
  active_notes : Int32
  suppressed_count : Int32
  blocked_hits : Array[String]
  reasons : Array[String]
}

///|
fn contains_str(arr : Array[String], target : String) -> Bool {
  for item in arr {
    if item == target {
      return true
    }
  }
  false
}

///|
/// Resolves the effective severity of `finding` after applying `rule_overrides`.
pub fn effective_severity(finding : Finding, policy : PolicyConfig) -> Severity {
  policy.rule_overrides.get(finding.rule_id).unwrap_or(finding.level)
}

///|
fn evaluate_findings_against_policy(
  findings : Array[Finding],
  diagnostics : Array[ValidationDiagnostic],
  policy : PolicyConfig,
) -> GateDecision {
  let reasons : Array[String] = []
  let blocked_hits : Array[String] = []
  let mut active_errors = 0
  let mut active_warnings = 0
  let mut active_notes = 0
  let mut suppressed_count = 0
  let mut fail_on_hits = 0

  if policy.fail_on_schema_diagnostics && !diagnostics.is_empty() {
    reasons.push(
      "SARIF validation failed with \{diagnostics.length()} diagnostic(s)",
    )
  }

  for f in findings {
    if contains_str(policy.ignored_rules, f.rule_id) {
      continue
    }
    if f.suppressed && !policy.include_suppressed {
      suppressed_count += 1
      continue
    }
    let sev = effective_severity(f, policy)
    if contains_str(policy.blocked_rules, f.rule_id) &&
      !contains_str(blocked_hits, f.rule_id) {
      blocked_hits.push(f.rule_id)
    }
    if policy.fail_on is Some(min_sev) && sev.is_at_least(min_sev) {
      fail_on_hits += 1
    }
    match sev {
      Error => active_errors += 1
      Warning => active_warnings += 1
      Note => active_notes += 1
      NoneLevel => ()
    }
  }

  if !blocked_hits.is_empty() {
    let joined = blocked_hits.join(", ")
    reasons.push("Blocked rule(s) triggered: \{joined}")
  }
  if policy.fail_on is Some(min_sev) && fail_on_hits > 0 {
    reasons.push(
      "\{fail_on_hits} finding(s) met or exceeded fail_on severity '\{min_sev.label()}'",
    )
  }
  if active_errors > policy.max_errors {
    reasons.push(
      "Active errors (\{active_errors}) exceed max_errors (\{policy.max_errors})",
    )
  }
  if active_warnings > policy.max_warnings {
    reasons.push(
      "Active warnings (\{active_warnings}) exceed max_warnings (\{policy.max_warnings})",
    )
  }
  if policy.max_notes is Some(limit) && active_notes > limit {
    reasons.push("Active notes (\{active_notes}) exceed max_notes (\{limit})")
  }

  {
    passed: reasons.is_empty(),
    active_errors,
    active_warnings,
    active_notes,
    suppressed_count,
    blocked_hits,
    reasons,
  }
}

///|
/// Evaluates a `PolicyConfig` against every finding in `report`.
pub fn evaluate_policy(
  report : AuditReport,
  policy : PolicyConfig,
) -> GateDecision {
  evaluate_findings_against_policy(report.findings, report.diagnostics, policy)
}
