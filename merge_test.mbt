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
test "merge_sarif_inputs coalesces matching tools, deduplicates, and escalates severity" {
  let shard_a =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
    #|    "results": [
    #|      { "ruleId": "SEC-1", "level": "warning", "message": { "text": "Shared issue" }, "partialFingerprints": { "primaryLocationLineHash": "fp-shared" } },
    #|      { "ruleId": "SEC-2", "level": "note", "message": { "text": "Shard A only" }, "partialFingerprints": { "primaryLocationLineHash": "fp-a" } }
    #|    ]
    #|  }]
    #|}
  let shard_b =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
    #|      "results": [
    #|        { "ruleId": "SEC-1", "level": "error", "message": { "text": "Shared issue" }, "partialFingerprints": { "primaryLocationLineHash": "fp-shared" } }
    #|      ]
    #|    },
    #|    {
    #|      "tool": { "driver": { "name": "Trivy", "version": "0.58.0" } },
    #|      "results": [
    #|        { "ruleId": "CVE-2026-0001", "level": "error", "message": { "text": "Vulnerable dep" }, "partialFingerprints": { "primaryLocationLineHash": "fp-trivy" } }
    #|      ]
    #|    }
    #|  ]
    #|}
  let (merged, stats) = @sarif_audit.merge_sarif_inputs([shard_a, shard_b])
  inspect(merged.is_valid(), content="true")
  inspect(stats.input_reports, content="2")
  inspect(stats.input_runs, content="3")
  inspect(stats.output_runs, content="2")
  inspect(stats.input_findings, content="4")
  inspect(stats.output_findings, content="3")
  inspect(stats.duplicates_removed, content="1")
  // Duplicate finding escalated from warning to error.
  inspect(merged.total_errors(), content="2")
  inspect(merged.total_warnings(), content="0")
  inspect(merged.total_notes(), content="1")
}

///|
test "merge_sarif_inputs preserves per-report schema diagnostics" {
  let valid = "{\"version\": \"2.1.0\", \"runs\": []}"
  let invalid = "{\"version\": \"1.0.0\", \"runs\": []}"
  let (merged, _) = @sarif_audit.merge_sarif_inputs([valid, invalid])
  inspect(merged.is_valid(), content="false")
  inspect(merged.diagnostics[0].path, content="report[1]:$.version")
}
