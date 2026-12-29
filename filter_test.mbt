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
test "matches_glob handles prefix dirs, single star, double star, and ?" {
  inspect(
    @sarif_audit.matches_glob("vendor/", "vendor/lib/a.mbt"),
    content="true",
  )
  inspect(
    @sarif_audit.matches_glob("vendor/", "src/vendor/a.mbt"),
    content="false",
  )
  inspect(@sarif_audit.matches_glob("src/*.mbt", "src/app.mbt"), content="true")
  inspect(
    @sarif_audit.matches_glob("src/*.mbt", "src/sub/app.mbt"),
    content="false",
  )
  inspect(
    @sarif_audit.matches_glob("src/**/*.mbt", "src/sub/deep/app.mbt"),
    content="true",
  )
  inspect(
    @sarif_audit.matches_glob("src/**/*.mbt", "src/app.mbt"),
    content="true",
  )
  inspect(@sarif_audit.matches_glob("test_?.mbt", "test_1.mbt"), content="true")
  inspect(
    @sarif_audit.matches_glob("test_?.mbt", "test_12.mbt"),
    content="false",
  )
}

///|
test "apply_filters drops suppressed, excluded paths, ignored rules, and low severity" {
  let sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "SEC-1",
    #|        "level": "error",
    #|        "message": { "text": "Real prod bug" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/auth.mbt" }, "region": { "startLine": 12 } } }]
    #|      },
    #|      {
    #|        "ruleId": "SEC-1",
    #|        "level": "error",
    #|        "message": { "text": "Vendor code" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "third_party/gen/x.mbt" }, "region": { "startLine": 5 } } }]
    #|      },
    #|      {
    #|        "ruleId": "NOISE-1",
    #|        "level": "warning",
    #|        "message": { "text": "Ignored lint rule" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/auth.mbt" }, "region": { "startLine": 20 } } }]
    #|      },
    #|      {
    #|        "ruleId": "INFO-1",
    #|        "level": "note",
    #|        "message": { "text": "Minor note" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/auth.mbt" }, "region": { "startLine": 30 } } }]
    #|      },
    #|      {
    #|        "ruleId": "SEC-2",
    #|        "level": "error",
    #|        "message": { "text": "Suppressed item" },
    #|        "suppressions": [{ "kind": "inSource", "status": "accepted" }]
    #|      }
    #|    ]
    #|  }]
    #|}
  let report = @sarif_audit.parse_and_validate(sarif)
  let cfg : @sarif_audit.FilterConfig = {
    ..@sarif_audit.FilterConfig::default_active(),
    exclude_paths: ["third_party/**"],
    ignore_rules: ["NOISE-1"],
    min_severity: Some(Warning),
  }
  let (filtered, stats) = @sarif_audit.apply_filters(report, cfg)
  inspect(stats.input_count, content="5")
  inspect(stats.kept_count, content="1")
  inspect(stats.dropped_suppressed, content="1")
  inspect(stats.dropped_path, content="1")
  inspect(stats.dropped_rule, content="1")
  inspect(stats.dropped_severity, content="1")
  inspect(filtered.total_errors(), content="1")
  inspect(filtered.findings[0].message, content="Real prod bug")
}
