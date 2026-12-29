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
/// End-to-end runnable CLI showcasing validation, multi-scanner merging,
/// glob/suppression filtering, baseline diffing, strict policy gating,
/// quality metrics, Markdown summaries, GitHub Actions annotations, and
/// CodeClimate/GitLab Code Quality export.
fn main {
  let baseline_sarif =
    #|{
    #|  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": {
    #|        "driver": {
    #|          "name": "Semgrep",
    #|          "version": "1.95.0",
    #|          "rules": [
    #|            { "id": "CWE-89", "defaultConfiguration": { "level": "error" } },
    #|            { "id": "STYLE-01", "defaultConfiguration": { "level": "warning" } }
    #|          ]
    #|        }
    #|      },
    #|      "results": [
    #|        {
    #|          "ruleId": "STYLE-01",
    #|          "message": { "text": "Prefer explicit timeout on HTTP client" },
    #|          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/client.mbt" }, "region": { "startLine": 42, "startColumn": 5 } } }],
    #|          "partialFingerprints": { "primaryLocationLineHash": "fp-legacy-01" }
    #|        }
    #|      ]
    #|    }
    #|  ]
    #|}

  let current_semgrep =
    #|{
    #|  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": {
    #|        "driver": {
    #|          "name": "Semgrep",
    #|          "version": "1.95.0",
    #|          "rules": [
    #|            { "id": "CWE-89", "defaultConfiguration": { "level": "error" } },
    #|            { "id": "STYLE-01", "defaultConfiguration": { "level": "warning" } }
    #|          ]
    #|        }
    #|      },
    #|      "results": [
    #|        {
    #|          "ruleId": "STYLE-01",
    #|          "message": { "text": "Prefer explicit timeout on HTTP client" },
    #|          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/client.mbt" }, "region": { "startLine": 42, "startColumn": 5 } } }],
    #|          "partialFingerprints": { "primaryLocationLineHash": "fp-legacy-01" }
    #|        },
    #|        {
    #|          "ruleId": "CWE-89",
    #|          "message": { "text": "Unsanitized SQL query built from user input" },
    #|          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 88, "startColumn": 12 } } }],
    #|          "partialFingerprints": { "primaryLocationLineHash": "fp-new-sqli" }
    #|        },
    #|        {
    #|          "ruleId": "CWE-89",
    #|          "message": { "text": "Generated vendor fixture" },
    #|          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "vendor/generated/mock.mbt" }, "region": { "startLine": 10 } } }]
    #|        }
    #|      ]
    #|    }
    #|  ]
    #|}

  let current_trivy =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": { "driver": { "name": "Trivy", "version": "0.58.0" } },
    #|      "results": [
    #|        {
    #|          "ruleId": "CVE-2026-1337",
    #|          "level": "warning",
    #|          "message": { "text": "Outdated TLS cipher configuration" },
    #|          "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/tls.mbt" }, "region": { "startLine": 19, "startColumn": 3 } } }],
    #|          "partialFingerprints": { "primaryLocationLineHash": "fp-trivy-tls" }
    #|        }
    #|      ]
    #|    }
    #|  ]
    #|}

  let baseline = @sarif.parse_and_validate(baseline_sarif)
  let (merged, merge_stats) = @sarif.merge_sarif_inputs([
    current_semgrep, current_trivy,
  ])
  let (filtered, filter_stats) = @sarif.apply_filters(merged, {
    ..@sarif.FilterConfig::default_active(),
    exclude_paths: ["vendor/**"],
  })
  let policy : @sarif.PolicyConfig = {
    ..@sarif.PolicyConfig::strict(),
    blocked_rules: ["CWE-89"],
  }
  let (diff, decision) = @sarif.evaluate_diff_policy(baseline, filtered, policy)
  let metrics = @sarif.analyze_metrics(filtered)

  println(
    "=== Pipeline Stats: merged \{merge_stats.input_findings}->\{merge_stats.output_findings}, filtered \{filter_stats.input_count}->\{filter_stats.kept_count} (dropped_path=\{filter_stats.dropped_path}) ===",
  )
  println(@sarif.render_markdown(filtered, decision, diff~))
  println("=== GitHub Actions Annotations ===")
  for line in @sarif.render_github_annotations_from_findings(diff.new_findings) {
    println(line)
  }
  println("\n=== Quality Metrics JSON ===")
  println(@sarif.metrics_json(metrics).stringify())
  println("\n=== CodeClimate / GitLab Code Quality JSON ===")
  println(@sarif.render_codeclimate_json(filtered, blocker_rules=["CWE-89"]))
}
