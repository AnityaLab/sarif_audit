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
test "escape_gha_data and escape_gha_property escape workflow command characters" {
  inspect(
    @sarif_audit.escape_gha_data("100% fail\r\nline2"),
    content="100%25 fail%0D%0Aline2",
  )
  inspect(
    @sarif_audit.escape_gha_property("a:b,c%d\ne"),
    content="a%3Ab%2Cc%25d%0Ae",
  )
}

///|
test "render_github_annotations emits severity commands with properties and cap" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "CodeQL" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "SEC:1,2",
    #|        "level": "error",
    #|        "message": { "text": "Bad input\nline 2 (100%)" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/main.mbt" }, "region": { "startLine": 42, "startColumn": 7 } } }]
    #|      },
    #|      {
    #|        "ruleId": "WARN-1",
    #|        "level": "warning",
    #|        "message": { "text": "Unused variable" }
    #|      },
    #|      {
    #|        "ruleId": "SUP-1",
    #|        "level": "error",
    #|        "message": { "text": "Suppressed error" },
    #|        "suppressions": [{ "kind": "inSource" }]
    #|      }
    #|    ]
    #|  }]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  let lines = @sarif_audit.render_github_annotations(report)
  inspect(lines.length(), content="2")
  inspect(
    lines[0],
    content="::error file=src/main.mbt,line=42,col=7,title=CodeQL (SEC%3A1%2C2)::Bad input%0Aline 2 (100%25)",
  )
  inspect(lines[1], content="::warning title=CodeQL (WARN-1)::Unused variable")
  let capped = @sarif_audit.render_github_annotations(report, max_annotations=1)
  inspect(capped.length(), content="1")
}
