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
test "analyze_metrics ranks rule frequencies, file hotspots, and coverage" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "CodeQL" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "CWE-89",
    #|        "level": "error",
    #|        "message": { "text": "SQLi 1" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 10 } } }],
    #|        "partialFingerprints": { "primaryLocationLineHash": "fp-1" }
    #|      },
    #|      {
    #|        "ruleId": "CWE-89",
    #|        "level": "error",
    #|        "message": { "text": "SQLi 2" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 25 } } }],
    #|        "partialFingerprints": { "primaryLocationLineHash": "fp-2" }
    #|      },
    #|      {
    #|        "ruleId": "STYLE-1",
    #|        "level": "warning",
    #|        "message": { "text": "Long line" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/ui.mbt" }, "region": { "startLine": 4 } } }]
    #|      },
    #|      {
    #|        "ruleId": "STYLE-1",
    #|        "level": "note",
    #|        "message": { "text": "Suppressed note" },
    #|        "suppressions": [{ "kind": "inSource" }]
    #|      }
    #|    ]
    #|  }]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  let metrics = @sarif_audit.analyze_metrics(report)
  inspect(metrics.total_findings, content="4")
  inspect(metrics.active_findings, content="3")
  inspect(metrics.suppressed_findings, content="1")
  inspect(metrics.location_coverage_pct, content="75")
  inspect(metrics.explicit_fingerprint_pct, content="50")
  inspect(metrics.suppression_rate_pct, content="25")
  inspect(metrics.rule_breakdown[0].rule_id, content="CWE-89")
  inspect(metrics.rule_breakdown[0].count, content="2")
  inspect(metrics.file_hotspots[0].uri, content="src/db.mbt")
  inspect(metrics.file_hotspots[0].weighted_score, content="20")
  inspect(metrics.file_hotspots[1].uri, content="src/ui.mbt")
  inspect(metrics.file_hotspots[1].weighted_score, content="3")

  let js = @sarif_audit.metrics_json(metrics).stringify()
  inspect(js.contains("\"weighted_score\":20"), content="true")
}

///|
test "analyze_metrics handles empty SARIF report cleanly" {
  let empty = @sarif_audit.parse_and_validate(
    "{\"version\":\"2.1.0\",\"runs\":[]}",
  )
  let metrics = @sarif_audit.analyze_metrics(empty)
  inspect(metrics.total_findings, content="0")
  inspect(metrics.location_coverage_pct, content="0")
  inspect(metrics.rule_breakdown.is_empty(), content="true")
  inspect(metrics.file_hotspots.is_empty(), content="true")
}
