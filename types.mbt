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
/// SARIF 2.1.0 result severity level.
#derive(Eq, @debug.Debug)
pub(all) enum Severity {
  Error
  Warning
  Note
  NoneLevel
}

///|
/// Returns the canonical SARIF lowercase string for a severity level.
pub fn Severity::label(self : Severity) -> String {
  match self {
    Error => "error"
    Warning => "warning"
    Note => "note"
    NoneLevel => "none"
  }
}

///|
/// Returns a numeric severity rank (`none=0`, `note=1`, `warning=2`, `error=3`).
pub fn Severity::rank(self : Severity) -> Int32 {
  match self {
    NoneLevel => 0
    Note => 1
    Warning => 2
    Error => 3
  }
}

///|
/// Returns `true` when `self` is at least as severe as `minimum`.
pub fn Severity::is_at_least(self : Severity, minimum : Severity) -> Bool {
  self.rank() >= minimum.rank()
}

///|
/// Parses a SARIF 2.1.0 `level` string (`error`, `warning`, `note`, `none`).
pub fn Severity::parse(level : String) -> Severity? {
  match level {
    "error" => Some(Error)
    "warning" => Some(Warning)
    "note" => Some(Note)
    "none" => Some(NoneLevel)
    _ => None
  }
}

///|
/// Primary source location of a SARIF finding.
#derive(Eq, @debug.Debug)
pub(all) struct PhysicalLocation {
  uri : String
  start_line : Int32
  start_column : Int32
}

///|
/// Suppression metadata attached to a SARIF result (`suppressions[]`).
#derive(Eq, @debug.Debug)
pub(all) struct Suppression {
  kind : String
  status : String
  justification : String
}

///|
/// A normalized static-analysis finding extracted from a SARIF run.
#derive(Eq, @debug.Debug)
pub(all) struct Finding {
  run_index : Int32
  tool_name : String
  rule_id : String
  level : Severity
  message : String
  location : PhysicalLocation?
  fingerprint : String
  has_explicit_fingerprint : Bool
  suppressed : Bool
  suppressions : Array[Suppression]
}

///|
/// Aggregated counts and metadata for a single SARIF run.
#derive(Eq, @debug.Debug)
pub(all) struct RunSummary {
  tool_name : String
  tool_version : String
  rule_count : Int32
  finding_count : Int32
  active_errors : Int32
  active_warnings : Int32
  active_notes : Int32
  suppressed_count : Int32
}

///|
/// Schema or semantic validation diagnostic pointing to a JSON path.
#derive(Eq, @debug.Debug)
pub(all) struct ValidationDiagnostic {
  path : String
  code : String
  message : String
}

///|
/// Full parsed and validated SARIF 2.1.0 audit report.
#derive(Eq, @debug.Debug)
pub(all) struct AuditReport {
  schema_version : String
  schema_uri : String
  runs : Array[RunSummary]
  findings : Array[Finding]
  diagnostics : Array[ValidationDiagnostic]
}

///|
/// Returns `true` when the document passed SARIF 2.1.0 validation with zero
/// schema diagnostics.
pub fn AuditReport::is_valid(self : AuditReport) -> Bool {
  self.diagnostics.is_empty()
}

///|
/// Total active (non-suppressed) `error`-level findings across all runs.
pub fn AuditReport::total_errors(self : AuditReport) -> Int32 {
  let mut total = 0
  for run in self.runs {
    total += run.active_errors
  }
  total
}

///|
/// Total active (non-suppressed) `warning`-level findings across all runs.
pub fn AuditReport::total_warnings(self : AuditReport) -> Int32 {
  let mut total = 0
  for run in self.runs {
    total += run.active_warnings
  }
  total
}

///|
/// Total active (non-suppressed) `note`-level findings across all runs.
pub fn AuditReport::total_notes(self : AuditReport) -> Int32 {
  let mut total = 0
  for run in self.runs {
    total += run.active_notes
  }
  total
}

///|
/// Total suppressed findings across all runs.
pub fn AuditReport::total_suppressed(self : AuditReport) -> Int32 {
  let mut total = 0
  for run in self.runs {
    total += run.suppressed_count
  }
  total
}
