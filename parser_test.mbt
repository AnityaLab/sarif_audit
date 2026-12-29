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
test "parse_and_validate extracts runs, rule-inherited levels, and suppressions" {
  let sarif =
    #|{
    #|  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    #|  "version": "2.1.0",
    #|  "runs": [
    #|    {
    #|      "tool": {
    #|        "driver": {
    #|          "name": "CodeQL",
    #|          "version": "2.20.0",
    #|          "rules": [
    #|            { "id": "CWE-89", "defaultConfiguration": { "level": "error" } },
    #|            { "id": "INFO-1", "defaultConfiguration": { "level": "note" } }
    #|          ]
    #|        }
    #|      },
    #|      "results": [
    #|        {
    #|          "ruleId": "CWE-89",
    #|          "message": { "text": "SQL injection sink" },
    #|          "locations": [
    #|            {
    #|              "physicalLocation": {
    #|                "artifactLocation": { "uri": "src/query.mbt" },
    #|                "region": { "startLine": 15, "startColumn": 4 }
    #|              }
    #|            }
    #|          ],
    #|          "partialFingerprints": { "primaryLocationLineHash": "hash-sqli-1" }
    #|        },
    #|        {
    #|          "ruleId": "CWE-89",
    #|          "level": "error",
    #|          "message": { "text": "Fixture false positive" },
    #|          "suppressions": [{ "kind": "inSource", "status": "accepted", "justification": "Test data" }]
    #|        },
    #|        {
    #|          "ruleId": "INFO-1",
    #|          "message": { "markdown": "Prefer `const` binding" }
    #|        }
    #|      ]
    #|    }
    #|  ]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  inspect(report.is_valid(), content="true")
  inspect(report.schema_version, content="2.1.0")
  inspect(report.runs.length(), content="1")
  inspect(report.findings.length(), content="3")
  inspect(report.total_errors(), content="1")
  inspect(report.total_notes(), content="1")
  inspect(report.total_suppressed(), content="1")
  inspect(report.findings[0].level.label(), content="error")
  inspect(report.findings[0].has_explicit_fingerprint, content="true")
  inspect(report.findings[1].suppressions[0].justification, content="Test data")
  inspect(report.findings[2].level.label(), content="note")
  inspect(report.findings[2].has_explicit_fingerprint, content="false")
}

///|
test "parse_and_validate reports JSON syntax and SARIF 2.1.0 schema diagnostics" {
  let bad_json = @sarif_audit.parse_and_validate("{broken")
  inspect(bad_json.is_valid(), content="false")
  inspect(bad_json.diagnostics[0].code, content="JSON_PARSE_ERROR")

  let non_obj = @sarif_audit.parse_and_validate("[]")
  inspect(non_obj.diagnostics[0].code, content="INVALID_ROOT")

  let broken_schema = @sarif_audit.parse_and_validate(
    (
      #|{"version": "2.0.0", "runs": [{"tool": {"driver": {"name": ""}}, "results": [{"ruleId": "R1", "level": "critical", "message": {}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.mbt"}, "region": {"startLine": 0, "startColumn": -1}}}]}]}]}
    ),
  )
  let codes = broken_schema.diagnostics.map(d => d.code)
  debug_inspect(
    codes,
    content=(
      #|[
      #|  "UNSUPPORTED_VERSION",
      #|  "MISSING_TOOL_NAME",
      #|  "MISSING_MESSAGE_TEXT",
      #|  "INVALID_LEVEL",
      #|  "INVALID_LINE",
      #|  "INVALID_COLUMN",
      #|]
    ),
  )
}
