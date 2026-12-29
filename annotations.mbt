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
/// Escapes message text according to GitHub Actions workflow command rules.
pub fn escape_gha_data(text : String) -> String {
  let sb = StringBuilder()
  for c in text {
    match c {
      '%' => sb.write_string("%25")
      '\r' => sb.write_string("%0D")
      '\n' => sb.write_string("%0A")
      _ => sb.write_char(c)
    }
  }
  sb.to_string()
}

///|
/// Escapes property values (`file`, `title`) for GitHub Actions workflow commands.
pub fn escape_gha_property(text : String) -> String {
  let sb = StringBuilder()
  for c in text {
    match c {
      '%' => sb.write_string("%25")
      '\r' => sb.write_string("%0D")
      '\n' => sb.write_string("%0A")
      ':' => sb.write_string("%3A")
      ',' => sb.write_string("%2C")
      _ => sb.write_char(c)
    }
  }
  sb.to_string()
}

///|
fn gha_command_for_severity(level : Severity) -> String {
  match level {
    Error => "error"
    Warning => "warning"
    Note | NoneLevel => "notice"
  }
}

///|
/// Formats a single `Finding` as a GitHub Actions workflow annotation line.
pub fn format_github_annotation(finding : Finding) -> String {
  let cmd = gha_command_for_severity(finding.level)
  let props : Array[String] = []
  if finding.location is Some(loc) {
    if !loc.uri.is_empty() {
      props.push("file=\{escape_gha_property(loc.uri)}")
    }
    if loc.start_line > 0 {
      props.push("line=\{loc.start_line}")
    }
    if loc.start_column > 0 {
      props.push("col=\{loc.start_column}")
    }
  }
  let title = if finding.tool_name.is_empty() {
    finding.rule_id
  } else {
    "\{finding.tool_name} (\{finding.rule_id})"
  }
  props.push("title=\{escape_gha_property(title)}")
  let prop_str = props.join(",")
  let msg = escape_gha_data(finding.message)
  "::\{cmd} \{prop_str}::\{msg}"
}

///|
/// Emits GitHub Actions workflow command annotations for a list of findings,
/// ordered by severity descending and bounded by `max_annotations`.
pub fn render_github_annotations_from_findings(
  findings : Array[Finding],
  include_suppressed~ : Bool = false,
  max_annotations~ : Int32 = 50,
) -> Array[String] {
  if max_annotations <= 0 {
    return []
  }
  let sorted = sort_findings_by_severity(findings)
  let lines : Array[String] = []
  for f in sorted {
    if f.suppressed && !include_suppressed {
      continue
    }
    if lines.length() >= max_annotations {
      break
    }
    lines.push(format_github_annotation(f))
  }
  lines
}

///|
/// Emits GitHub Actions workflow command annotations for an `AuditReport`.
pub fn render_github_annotations(
  report : AuditReport,
  include_suppressed~ : Bool = false,
  max_annotations~ : Int32 = 50,
) -> Array[String] {
  render_github_annotations_from_findings(
    report.findings,
    include_suppressed~,
    max_annotations~,
  )
}
