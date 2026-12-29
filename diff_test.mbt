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
test "diff_baseline and evaluate_diff_policy isolate newly introduced findings" {
  let base_json =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Lint" } },
    #|    "results": [
    #|      { "ruleId": "L1", "level": "warning", "message": { "text": "Legacy warning" }, "partialFingerprints": { "primaryLocationLineHash": "fp-1" } },
    #|      { "ruleId": "L2", "level": "error", "message": { "text": "Fixed bug" }, "partialFingerprints": { "primaryLocationLineHash": "fp-2" } }
    #|    ]
    #|  }]
    #|}
  let curr_clean_json =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Lint" } },
    #|    "results": [
    #|      { "ruleId": "L1", "level": "warning", "message": { "text": "Legacy warning" }, "partialFingerprints": { "primaryLocationLineHash": "fp-1" } }
    #|    ]
    #|  }]
    #|}
  let curr_reg_json =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Lint" } },
    #|    "results": [
    #|      { "ruleId": "L1", "level": "warning", "message": { "text": "Legacy warning" }, "partialFingerprints": { "primaryLocationLineHash": "fp-1" } },
    #|      { "ruleId": "L3", "level": "error", "message": { "text": "New regression" }, "partialFingerprints": { "primaryLocationLineHash": "fp-3" } }
    #|    ]
    #|  }]
    #|}

  let base = @sarif_audit.parse_and_validate(base_json)
  let curr_clean = @sarif_audit.parse_and_validate(curr_clean_json)
  let (diff_clean, dec_clean) = @sarif_audit.evaluate_diff_policy(
    base,
    curr_clean,
    @sarif_audit.PolicyConfig::strict(),
  )
  inspect(diff_clean.new_findings.length(), content="0")
  inspect(diff_clean.resolved_findings.length(), content="1")
  inspect(diff_clean.unchanged_count, content="1")
  inspect(dec_clean.passed, content="true")

  let curr_reg = @sarif_audit.parse_and_validate(curr_reg_json)
  let (diff_reg, dec_reg) = @sarif_audit.evaluate_diff_policy(
    base,
    curr_reg,
    @sarif_audit.PolicyConfig::strict(),
  )
  inspect(diff_reg.new_findings.length(), content="1")
  inspect(diff_reg.new_findings[0].rule_id, content="L3")
  inspect(dec_reg.passed, content="false")
}

///|
test "stable_fingerprint hashes composite fallback deterministically" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "SEC-1",
    #|        "level": "error",
    #|        "message": { "text": "Danger" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/a.mbt" }, "region": { "startLine": 10 } } }]
    #|      }
    #|    ]
    #|  }]
    #|}
  let r1 = @sarif_audit.parse_and_validate(sarif)
  let r2 = @sarif_audit.parse_and_validate(sarif)
  let fp1 = @sarif_audit.stable_fingerprint(r1.findings[0])
  let fp2 = @sarif_audit.stable_fingerprint(r2.findings[0])
  inspect(fp1 == fp2, content="true")
  inspect(fp1.length(), content="16")
}
