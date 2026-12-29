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
test "Severity parse, label, rank, and threshold ordering" {
  inspect(@sarif_audit.Severity::parse("error") == Some(Error), content="true")
  inspect(
    @sarif_audit.Severity::parse("warning") == Some(Warning),
    content="true",
  )
  inspect(@sarif_audit.Severity::parse("note") == Some(Note), content="true")
  inspect(
    @sarif_audit.Severity::parse("none") == Some(NoneLevel),
    content="true",
  )
  inspect(@sarif_audit.Severity::parse("critical") is None, content="true")
  inspect(@sarif_audit.Severity::Error.label(), content="error")
  inspect(@sarif_audit.Severity::Error.rank(), content="3")
  inspect(@sarif_audit.Severity::Warning.is_at_least(Note), content="true")
  inspect(@sarif_audit.Severity::Note.is_at_least(Warning), content="false")
}

///|
test "AuditReport totals aggregate across multiple runs" {
  let report : @sarif_audit.AuditReport = {
    schema_version: "2.1.0",
    schema_uri: "",
    runs: [
      {
        tool_name: "ToolA",
        tool_version: "1.0",
        rule_count: 2,
        finding_count: 3,
        active_errors: 1,
        active_warnings: 1,
        active_notes: 0,
        suppressed_count: 1,
      },
      {
        tool_name: "ToolB",
        tool_version: "2.0",
        rule_count: 1,
        finding_count: 2,
        active_errors: 0,
        active_warnings: 1,
        active_notes: 1,
        suppressed_count: 0,
      },
    ],
    findings: [],
    diagnostics: [],
  }
  inspect(report.is_valid(), content="true")
  inspect(report.total_errors(), content="1")
  inspect(report.total_warnings(), content="2")
  inspect(report.total_notes(), content="1")
  inspect(report.total_suppressed(), content="1")
}
