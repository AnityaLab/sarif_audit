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
fn format_location(loc : PhysicalLocation?) -> String {
  match loc {
    Some({ uri, start_line, start_column, }) =>
      if start_line > 0 && start_column > 0 {
        "\{uri}:\{start_line}:\{start_column}"
      } else if start_line > 0 {
        "\{uri}:\{start_line}"
      } else if !uri.is_empty() {
        uri
      } else {
        "-"
      }
    None => "-"
  }
}

///|
fn escape_markdown_cell(text : String) -> String {
  let sb = StringBuilder()
  for c in text {
    match c {
      '|' => sb.write_string("\\|")
      '\n' | '\r' => sb.write_char(' ')
      _ => sb.write_char(c)
    }
  }
  sb.to_string()
}

///|
fn sort_findings_by_severity(findings : Array[Finding]) -> Array[Finding] {
  let copy = findings.copy()
  copy.sort_by((a, b) => {
    if a.suppressed != b.suppressed {
      if a.suppressed {
        return 1
      } else {
        return -1
      }
    }
    let rank_diff = b.level.rank() - a.level.rank()
    if rank_diff != 0 {
      return rank_diff
    }
    a.rule_id.compare(b.rule_id)
  })
  copy
}

///|
/// Renders a deterministic GitHub-flavored Markdown summary suitable for CI
/// step summaries and pull-request comments.
pub fn render_markdown(
  report : AuditReport,
  decision : GateDecision,
  diff? : BaselineDiff,
  max_findings~ : Int32 = 25,
) -> String {
  let sb = StringBuilder()
  let status = if decision.passed { "PASS" } else { "FAIL" }
  sb.write_string("## SARIF 2.1.0 Audit Summary: \{status}\n\n")
  sb.write_string(
    "- **Schema**: `\{report.schema_version}` (valid: `\{report.is_valid()}`)\n",
  )
  sb.write_string(
    "- **Evaluated Counts**: errors=`\{decision.active_errors}`, warnings=`\{decision.active_warnings}`, notes=`\{decision.active_notes}`, suppressed=`\{decision.suppressed_count}`\n",
  )
  if diff is Some(d) {
    sb.write_string(
      "- **Baseline Diff**: +\{d.new_findings.length()} new, -\{d.resolved_findings.length()} resolved, \{d.unchanged_count} unchanged\n",
    )
  }
  if !decision.reasons.is_empty() {
    sb.write_string("\n### Policy Gate Failure Reasons\n")
    for reason in decision.reasons {
      sb.write_string("- \{reason}\n")
    }
  }
  if !report.runs.is_empty() {
    sb.write_string("\n### Runs\n")
    sb.write_string(
      "| Tool | Version | Rules | Findings | Errors | Warnings | Notes | Suppressed |\n",
    )
    sb.write_string(
      "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    )
    for run in report.runs {
      let ver = if run.tool_version.is_empty() { "-" } else { run.tool_version }
      sb.write_string(
        "| \{escape_markdown_cell(run.tool_name)} | \{escape_markdown_cell(ver)} | \{run.rule_count} | \{run.finding_count} | \{run.active_errors} | \{run.active_warnings} | \{run.active_notes} | \{run.suppressed_count} |\n",
      )
    }
  }
  let raw_findings = match diff {
    Some(d) => d.new_findings
    None => report.findings
  }
  if !raw_findings.is_empty() && max_findings > 0 {
    let sorted = sort_findings_by_severity(raw_findings)
    let heading = if diff is Some(_) { "New Findings" } else { "Findings" }
    sb.write_string("\n### \{heading}\n")
    sb.write_string("| Level | Tool | Rule | Location | Message |\n")
    sb.write_string("| :--- | :--- | :--- | :--- | :--- |\n")
    let limit = if sorted.length() < max_findings {
      sorted.length()
    } else {
      max_findings
    }
    for i in 0..<limit {
      let f = sorted[i]
      let badge = if f.suppressed {
        "\{f.level.label()} (suppressed)"
      } else {
        f.level.label()
      }
      let loc = format_location(f.location)
      sb.write_string(
        "| \{badge} | \{escape_markdown_cell(f.tool_name)} | `\{escape_markdown_cell(f.rule_id)}` | `\{escape_markdown_cell(loc)}` | \{escape_markdown_cell(f.message)} |\n",
      )
    }
    if sorted.length() > limit {
      let remaining = sorted.length() - limit
      sb.write_string("\n_...and \{remaining} more finding(s) omitted._\n")
    }
  }
  if !report.diagnostics.is_empty() {
    sb.write_string("\n### Validation Diagnostics\n")
    for d in report.diagnostics {
      sb.write_string("- `\{d.code}` at `\{d.path}`: \{d.message}\n")
    }
  }
  sb.to_string()
}

///|
/// Exports a compact machine-readable JSON summary for CI pipelines and dashboards.
pub fn summary_json(
  report : AuditReport,
  decision : GateDecision,
  diff? : BaselineDiff,
) -> Json {
  let obj : Map[String, Json] = Map([])
  obj["passed"] = Json::boolean(decision.passed)
  obj["schema_version"] = Json::string(report.schema_version)
  obj["schema_valid"] = Json::boolean(report.is_valid())
  obj["counts"] = Json::object({
    "errors": Json::number(decision.active_errors.to_double()),
    "warnings": Json::number(decision.active_warnings.to_double()),
    "notes": Json::number(decision.active_notes.to_double()),
    "suppressed": Json::number(decision.suppressed_count.to_double()),
  })
  obj["blocked_hits"] = Json::array(
    decision.blocked_hits.map(r => Json::string(r)),
  )
  obj["reasons"] = Json::array(decision.reasons.map(r => Json::string(r)))
  obj["diagnostics"] = Json::array(
    report.diagnostics.map(d => {
      Json::object({
        "path": Json::string(d.path),
        "code": Json::string(d.code),
        "message": Json::string(d.message),
      })
    }),
  )
  if diff is Some(d) {
    obj["diff"] = Json::object({
      "new_count": Json::number(d.new_findings.length().to_double()),
      "resolved_count": Json::number(d.resolved_findings.length().to_double()),
      "unchanged_count": Json::number(d.unchanged_count.to_double()),
    })
  }
  Json::object(obj)
}
