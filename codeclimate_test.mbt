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
test "codeclimate_severity maps SARIF levels and blocker overrides" {
  inspect(@sarif_audit.codeclimate_severity(Error), content="critical")
  inspect(
    @sarif_audit.codeclimate_severity(Error, is_blocker=true),
    content="blocker",
  )
  inspect(@sarif_audit.codeclimate_severity(Warning), content="major")
  inspect(@sarif_audit.codeclimate_severity(Note), content="minor")
  inspect(@sarif_audit.codeclimate_severity(NoneLevel), content="info")
}

///|
test "render_codeclimate_json emits GitLab Code Quality compatible array" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "CWE-89",
    #|        "level": "error",
    #|        "message": { "text": "SQL injection" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 55 } } }],
    #|        "partialFingerprints": { "primaryLocationLineHash": "cc-fp-1" }
    #|      },
    #|      {
    #|        "ruleId": "STYLE-1",
    #|        "level": "warning",
    #|        "message": { "text": "Suppressed style item" },
    #|        "suppressions": [{ "kind": "inSource" }]
    #|      }
    #|    ]
    #|  }]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  let out = @sarif_audit.render_codeclimate_json(report, blocker_rules=[
    "CWE-89",
  ])
  inspect(out.contains("\"type\":\"issue\""), content="true")
  inspect(out.contains("\"check_name\":\"Semgrep/CWE-89\""), content="true")
  inspect(out.contains("\"severity\":\"blocker\""), content="true")
  inspect(out.contains("\"categories\":[\"Security\"]"), content="true")
  inspect(out.contains("\"fingerprint\":\"cc-fp-1\""), content="true")
  inspect(out.contains("\"path\":\"src/db.mbt\""), content="true")
  inspect(out.contains("\"begin\":55"), content="true")
  inspect(out.contains("STYLE-1"), content="false")
}
