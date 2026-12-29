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
/// Options controlling multi-run and multi-file SARIF log merging.
#derive(Eq, @debug.Debug)
pub(all) struct MergeOptions {
  deduplicate_by_fingerprint : Bool
  coalesce_same_tool_runs : Bool
  escalate_severity_on_duplicate : Bool
}

///|
/// Default merge options: coalesce matching tool runs, deduplicate by
/// fingerprint, and retain the highest severity when duplicates disagree.
pub fn MergeOptions::default_options() -> MergeOptions {
  {
    deduplicate_by_fingerprint: true,
    coalesce_same_tool_runs: true,
    escalate_severity_on_duplicate: true,
  }
}

///|
/// Statistics emitted by a SARIF merge operation.
#derive(Eq, @debug.Debug)
pub(all) struct MergeStats {
  input_reports : Int32
  input_runs : Int32
  output_runs : Int32
  input_findings : Int32
  output_findings : Int32
  duplicates_removed : Int32
}

///|
/// Merges multiple parsed `AuditReport`s into one unified SARIF 2.1.0 report,
/// optionally coalescing runs from the same `(tool_name, tool_version)` and
/// deduplicating findings by deterministic fingerprint.
pub fn merge_reports(
  reports : Array[AuditReport],
  options~ : MergeOptions = MergeOptions::default_options(),
) -> (AuditReport, MergeStats) {
  let merged_runs : Array[RunSummary] = []
  let run_key_to_idx : Map[String, Int32] = Map([])
  let merged_findings : Array[Finding] = []
  let fp_to_idx : Map[String, Int32] = Map([])
  let merged_diags : Array[ValidationDiagnostic] = []
  let mut schema_uri = ""
  let mut input_runs = 0
  let mut input_findings = 0
  let mut duplicates_removed = 0

  for rep_idx, rep in reports {
    if schema_uri.is_empty() && !rep.schema_uri.is_empty() {
      schema_uri = rep.schema_uri
    }
    for d in rep.diagnostics {
      merged_diags.push({ ..d, path: "report[\{rep_idx}]:\{d.path}", })
    }
    let local_to_merged_run : Array[Int32] = []
    for run in rep.runs {
      input_runs += 1
      let key = "\{run.tool_name}@\{run.tool_version}"
      if options.coalesce_same_tool_runs && run_key_to_idx.get(key) is Some(idx) {
        let existing = merged_runs[idx]
        merged_runs[idx] = {
          ..existing,
          rule_count: if run.rule_count > existing.rule_count {
            run.rule_count
          } else {
            existing.rule_count
          },
        }
        local_to_merged_run.push(idx)
      } else {
        let new_idx = merged_runs.length()
        merged_runs.push({
          ..run,
          finding_count: 0,
          active_errors: 0,
          active_warnings: 0,
          active_notes: 0,
          suppressed_count: 0,
        })
        run_key_to_idx[key] = new_idx
        local_to_merged_run.push(new_idx)
      }
    }

    for f in rep.findings {
      input_findings += 1
      let mapped_run = if f.run_index >= 0 &&
        f.run_index < local_to_merged_run.length() {
        local_to_merged_run[f.run_index]
      } else {
        0
      }
      let remapped : Finding = { ..f, run_index: mapped_run, }
      if options.deduplicate_by_fingerprint {
        let fp = stable_fingerprint(remapped)
        match fp_to_idx.get(fp) {
          Some(existing_idx) => {
            duplicates_removed += 1
            let existing = merged_findings[existing_idx]
            let new_level = if options.escalate_severity_on_duplicate &&
              remapped.level.rank() > existing.level.rank() {
              remapped.level
            } else {
              existing.level
            }
            let new_suppressed = existing.suppressed && remapped.suppressed
            merged_findings[existing_idx] = {
              ..existing,
              level: new_level,
              suppressed: new_suppressed,
            }
          }
          None => {
            fp_to_idx[fp] = merged_findings.length()
            merged_findings.push(remapped)
          }
        }
      } else {
        merged_findings.push(remapped)
      }
    }
  }

  let finalized_runs = rebuild_run_summaries(merged_runs, merged_findings)
  let merged : AuditReport = {
    schema_version: "2.1.0",
    schema_uri,
    runs: finalized_runs,
    findings: merged_findings,
    diagnostics: merged_diags,
  }
  let stats : MergeStats = {
    input_reports: reports.length(),
    input_runs,
    output_runs: finalized_runs.length(),
    input_findings,
    output_findings: merged_findings.length(),
    duplicates_removed,
  }
  (merged, stats)
}

///|
/// Parses and merges multiple raw SARIF 2.1.0 JSON payloads in a single call.
pub fn merge_sarif_inputs(
  inputs : Array[String],
  options~ : MergeOptions = MergeOptions::default_options(),
) -> (AuditReport, MergeStats) {
  let reports = inputs.map(s => parse_and_validate(s))
  merge_reports(reports, options~)
}
