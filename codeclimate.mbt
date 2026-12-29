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
/// Maps a SARIF severity level to a CodeClimate / GitLab Code Quality severity
/// string (`blocker`, `critical`, `major`, `minor`, `info`).
pub fn codeclimate_severity(
  level : Severity,
  is_blocker~ : Bool = false,
) -> String {
  if is_blocker {
    return "blocker"
  }
  match level {
    Error => "critical"
    Warning => "major"
    Note => "minor"
    NoneLevel => "info"
  }
}

///|
fn infer_codeclimate_category(rule_id : String) -> String {
  if rule_id.has_prefix("CWE-") ||
    rule_id.has_prefix("SEC-") ||
    rule_id.has_prefix("CVE-") {
    "Security"
  } else {
    "Bug Risk"
  }
}

///|
/// Converts an `AuditReport` into a CodeClimate / GitLab Code Quality JSON
/// array (`gl-code-quality-report.json`).
pub fn to_codeclimate_json(
  report : AuditReport,
  include_suppressed~ : Bool = false,
  blocker_rules~ : Array[String] = [],
) -> Json {
  let issues : Array[Json] = []
  let sorted = sort_findings_by_severity(report.findings)
  for f in sorted {
    if f.suppressed && !include_suppressed {
      continue
    }
    let (path, begin_line) = match f.location {
      Some(loc) =>
        (
          if loc.uri.is_empty() {
            "unknown"
          } else {
            loc.uri
          },
          if loc.start_line > 0 {
            loc.start_line
          } else {
            1
          },
        )
      None => ("unknown", 1)
    }
    let sev = codeclimate_severity(
      f.level,
      is_blocker=contains_str(blocker_rules, f.rule_id),
    )
    let check_name = if f.tool_name.is_empty() {
      f.rule_id
    } else {
      "\{f.tool_name}/\{f.rule_id}"
    }
    issues.push(
      Json::object({
        "type": Json::string("issue"),
        "check_name": Json::string(check_name),
        "description": Json::string(f.message),
        "categories": Json::array([
          Json::string(infer_codeclimate_category(f.rule_id)),
        ]),
        "severity": Json::string(sev),
        "fingerprint": Json::string(stable_fingerprint(f)),
        "location": Json::object({
          "path": Json::string(path),
          "lines": Json::object({
            "begin": Json::number(begin_line.to_double()),
          }),
        }),
      }),
    )
  }
  Json::array(issues)
}

///|
/// Serializes an `AuditReport` directly into a compact CodeClimate JSON string.
pub fn render_codeclimate_json(
  report : AuditReport,
  include_suppressed~ : Bool = false,
  blocker_rules~ : Array[String] = [],
) -> String {
  to_codeclimate_json(report, include_suppressed~, blocker_rules~).stringify()
}
