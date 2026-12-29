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
test "render_markdown orders errors first, escapes cells, and respects max_findings" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "CodeQL", "version": "2.20.0" } },
    #|    "results": [
    #|      { "ruleId": "INFO-1", "level": "note", "message": { "text": "Low priority note" } },
    #|      {
    #|        "ruleId": "CWE-89",
    #|        "level": "error",
    #|        "message": { "text": "Unsafe | pipe\nnewline" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 12, "startColumn": 3 } } }]
    #|      },
    #|      { "ruleId": "WARN-1", "level": "warning", "message": { "text": "Medium warning" } }
    #|    ]
    #|  }]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  let decision = @sarif_audit.evaluate_policy(
    report,
    @sarif_audit.PolicyConfig::strict(),
  )
  let md = @sarif_audit.render_markdown(report, decision, max_findings=2)
  inspect(md.contains("## SARIF 2.1.0 Audit Summary: FAIL"), content="true")
  inspect(md.contains("Unsafe \\| pipe newline"), content="true")
  inspect(md.contains("`src/db.mbt:12:3`"), content="true")
  inspect(md.contains("...and 1 more finding(s) omitted."), content="true")
}

///|
test "summary_json outputs valid compact JSON with counts and diff" {
  let sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Lint\"}},\"results\":[]}]}"
  let report = @sarif_audit.parse_and_validate(sarif)
  let (diff, decision) = @sarif_audit.evaluate_diff_policy(
    report,
    report,
    @sarif_audit.PolicyConfig::strict(),
  )
  let text = @sarif_audit.summary_json(report, decision, diff~).stringify()
  inspect(text.contains("\"passed\":true"), content="true")
  inspect(text.contains("\"schema_valid\":true"), content="true")
  inspect(text.contains("\"new_count\":0"), content="true")
}
