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
fn add_diag(
  diags : Array[ValidationDiagnostic],
  path : String,
  code : String,
  message : String,
) -> Unit {
  diags.push({ path, code, message, })
}

///|
fn get_string_field(obj : Map[String, Json], key : String) -> String? {
  match obj.get(key) {
    Some(String(s)) => Some(s)
    _ => None
  }
}

///|
fn get_object_field(
  obj : Map[String, Json],
  key : String,
) -> Map[String, Json]? {
  match obj.get(key) {
    Some(Object(m)) => Some(m)
    _ => None
  }
}

///|
fn get_array_field(obj : Map[String, Json], key : String) -> Array[Json]? {
  match obj.get(key) {
    Some(Array(a)) => Some(a)
    _ => None
  }
}

///|
fn get_int_field(obj : Map[String, Json], key : String) -> Int32? {
  match obj.get(key) {
    Some(Number(n, ..)) => Some(n.to_int())
    _ => None
  }
}

///|
fn extract_rule_levels(
  driver : Map[String, Json],
  run_path : String,
  diags : Array[ValidationDiagnostic],
) -> (Int32, Map[String, Severity]) {
  let levels : Map[String, Severity] = Map([])
  match driver.get("rules") {
    None | Some(Null) => return (0, levels)
    Some(Array(rules)) => {
      for idx, rule_json in rules {
        let rule_path = "\{run_path}.tool.driver.rules[\{idx}]"
        match rule_json {
          Object(rule_obj) =>
            match get_string_field(rule_obj, "id") {
              Some(rule_id) if !rule_id.is_empty() =>
                if get_object_field(rule_obj, "defaultConfiguration")
                  is Some(cfg) &&
                  get_string_field(cfg, "level") is Some(level_str) {
                  match Severity::parse(level_str) {
                    Some(sev) => levels[rule_id] = sev
                    None =>
                      add_diag(
                        diags,
                        "\{rule_path}.defaultConfiguration.level",
                        "INVALID_LEVEL",
                        "Unsupported SARIF level '\{level_str}'",
                      )
                  }
                }
              _ =>
                add_diag(
                  diags,
                  "\{rule_path}.id",
                  "MISSING_RULE_ID",
                  "Rule descriptor is missing non-empty string field 'id'",
                )
            }
          _ =>
            add_diag(
              diags, rule_path, "INVALID_RULE", "Rule entry must be a JSON object",
            )
        }
      }
      (rules.length(), levels)
    }
    _ => {
      add_diag(
        diags,
        "\{run_path}.tool.driver.rules",
        "INVALID_RULES",
        "Field 'rules' must be a JSON array",
      )
      (0, levels)
    }
  }
}

///|
fn extract_location(
  res_obj : Map[String, Json],
  res_path : String,
  diags : Array[ValidationDiagnostic],
) -> PhysicalLocation? {
  guard get_array_field(res_obj, "locations") is Some(locs) else { return None }
  if locs.is_empty() {
    return None
  }
  match locs[0] {
    Object(loc_obj) => {
      guard get_object_field(loc_obj, "physicalLocation") is Some(phys) else {
        return None
      }
      let uri = match get_object_field(phys, "artifactLocation") {
        Some(art) => get_string_field(art, "uri").unwrap_or("")
        None => ""
      }
      let mut start_line = 0
      let mut start_column = 0
      if get_object_field(phys, "region") is Some(region) {
        if get_int_field(region, "startLine") is Some(line) {
          if line < 1 {
            add_diag(
              diags,
              "\{res_path}.locations[0].physicalLocation.region.startLine",
              "INVALID_LINE",
              "SARIF startLine must be >= 1, got \{line}",
            )
          } else {
            start_line = line
          }
        }
        if get_int_field(region, "startColumn") is Some(col) {
          if col < 1 {
            add_diag(
              diags,
              "\{res_path}.locations[0].physicalLocation.region.startColumn",
              "INVALID_COLUMN",
              "SARIF startColumn must be >= 1, got \{col}",
            )
          } else {
            start_column = col
          }
        }
      }
      Some({ uri, start_line, start_column, })
    }
    _ => {
      add_diag(
        diags,
        "\{res_path}.locations[0]",
        "INVALID_LOCATION",
        "Location entry must be a JSON object",
      )
      None
    }
  }
}

///|
fn extract_suppressions(
  res_obj : Map[String, Json],
  res_path : String,
  diags : Array[ValidationDiagnostic],
) -> Array[Suppression] {
  let out : Array[Suppression] = []
  match res_obj.get("suppressions") {
    None | Some(Null) => out
    Some(Array(items)) => {
      for idx, item in items {
        match item {
          Object(obj) => {
            let kind = get_string_field(obj, "kind").unwrap_or("inSource")
            let status = get_string_field(obj, "status").unwrap_or("accepted")
            let justification = get_string_field(obj, "justification").unwrap_or(
              "",
            )
            out.push({ kind, status, justification, })
          }
          _ =>
            add_diag(
              diags,
              "\{res_path}.suppressions[\{idx}]",
              "INVALID_SUPPRESSION",
              "Suppression entry must be a JSON object",
            )
        }
      }
      out
    }
    _ => {
      add_diag(
        diags,
        "\{res_path}.suppressions",
        "INVALID_SUPPRESSIONS",
        "Field 'suppressions' must be a JSON array",
      )
      out
    }
  }
}

///|
fn extract_fingerprint(
  res_obj : Map[String, Json],
  tool_name : String,
  rule_id : String,
  location : PhysicalLocation?,
  message : String,
) -> (String, Bool) {
  if get_object_field(res_obj, "partialFingerprints") is Some(pf) {
    if get_string_field(pf, "primaryLocationLineHash") is Some(hash) &&
      !hash.is_empty() {
      return (hash, true)
    }
    for _, v in pf {
      if v is String(s) && !s.is_empty() {
        return (s, true)
      }
    }
  }
  if get_object_field(res_obj, "fingerprints") is Some(fp) {
    for _, v in fp {
      if v is String(s) && !s.is_empty() {
        return (s, true)
      }
    }
  }
  let (uri, line) = match location {
    Some(loc) => (loc.uri, loc.start_line)
    None => ("", 0)
  }
  ("\{tool_name}|\{rule_id}|\{uri}|\{line}|\{message}", false)
}

///|
/// Parses a SARIF 2.1.0 JSON payload and validates its structure and semantics.
///
/// Always returns an `AuditReport` rather than aborting; any JSON syntax error
/// or SARIF 2.1.0 schema violation is recorded in `report.diagnostics`.
pub fn parse_and_validate(input : StringView) -> AuditReport {
  let diags : Array[ValidationDiagnostic] = []
  let runs_out : Array[RunSummary] = []
  let findings : Array[Finding] = []
  let root_json = @json.parse(input) catch {
    err => {
      add_diag(diags, "$", "JSON_PARSE_ERROR", err.to_string())
      return {
        schema_version: "",
        schema_uri: "",
        runs: runs_out,
        findings,
        diagnostics: diags,
      }
    }
  }
  guard root_json is Object(root) else {
    add_diag(diags, "$", "INVALID_ROOT", "SARIF log root must be a JSON object")
    return {
      schema_version: "",
      schema_uri: "",
      runs: runs_out,
      findings,
      diagnostics: diags,
    }
  }
  let schema_uri = get_string_field(root, "$schema").unwrap_or("")
  let schema_version = match get_string_field(root, "version") {
    Some(ver) => {
      if ver != "2.1.0" {
        add_diag(
          diags,
          "$.version",
          "UNSUPPORTED_VERSION",
          "Expected SARIF version '2.1.0', got '\{ver}'",
        )
      }
      ver
    }
    None => {
      add_diag(
        diags, "$.version", "MISSING_VERSION", "Missing required string field 'version'",
      )
      ""
    }
  }
  let raw_runs = match root.get("runs") {
    Some(Array(arr)) => arr
    None => {
      add_diag(
        diags, "$.runs", "MISSING_RUNS", "Missing required array field 'runs'",
      )
      return {
        schema_version,
        schema_uri,
        runs: runs_out,
        findings,
        diagnostics: diags,
      }
    }
    _ => {
      add_diag(
        diags, "$.runs", "INVALID_RUNS", "Field 'runs' must be a JSON array",
      )
      return {
        schema_version,
        schema_uri,
        runs: runs_out,
        findings,
        diagnostics: diags,
      }
    }
  }
  for run_idx, run_json in raw_runs {
    let run_path = "$.runs[\{run_idx}]"
    guard run_json is Object(run_obj) else {
      add_diag(
        diags, run_path, "INVALID_RUN", "Run entry must be a JSON object",
      )
      continue
    }
    let mut tool_name = ""
    let mut tool_version = ""
    let mut rule_count = 0
    let mut rule_levels : Map[String, Severity] = Map([])
    match get_object_field(run_obj, "tool") {
      Some(tool_obj) =>
        match get_object_field(tool_obj, "driver") {
          Some(driver_obj) => {
            match get_string_field(driver_obj, "name") {
              Some(name) if !name.is_empty() => tool_name = name
              _ =>
                add_diag(
                  diags,
                  "\{run_path}.tool.driver.name",
                  "MISSING_TOOL_NAME",
                  "Missing required non-empty 'tool.driver.name'",
                )
            }
            tool_version = get_string_field(driver_obj, "version").unwrap_or("")
            let (rc, rl) = extract_rule_levels(driver_obj, run_path, diags)
            rule_count = rc
            rule_levels = rl
          }
          None =>
            add_diag(
              diags,
              "\{run_path}.tool.driver",
              "MISSING_DRIVER",
              "Missing required object field 'tool.driver'",
            )
        }
      None =>
        add_diag(
          diags,
          "\{run_path}.tool",
          "MISSING_TOOL",
          "Missing required object field 'tool'",
        )
    }
    let mut active_errors = 0
    let mut active_warnings = 0
    let mut active_notes = 0
    let mut suppressed_count = 0
    let mut run_findings = 0
    match run_obj.get("results") {
      None | Some(Null) => ()
      Some(Array(results)) =>
        for res_idx, res_json in results {
          let res_path = "\{run_path}.results[\{res_idx}]"
          guard res_json is Object(res_obj) else {
            add_diag(
              diags, res_path, "INVALID_RESULT", "Result entry must be a JSON object",
            )
            continue
          }
          let rule_id = get_string_field(res_obj, "ruleId").unwrap_or("UNKNOWN")
          let message = match get_object_field(res_obj, "message") {
            Some(msg_obj) =>
              match get_string_field(msg_obj, "text") {
                Some(t) if !t.is_empty() => t
                _ =>
                  match get_string_field(msg_obj, "markdown") {
                    Some(m) if !m.is_empty() => m
                    _ => {
                      add_diag(
                        diags,
                        "\{res_path}.message",
                        "MISSING_MESSAGE_TEXT",
                        "Result message must contain non-empty 'text' or 'markdown'",
                      )
                      ""
                    }
                  }
              }
            None => {
              add_diag(
                diags,
                "\{res_path}.message",
                "MISSING_MESSAGE",
                "Result is missing required object field 'message'",
              )
              ""
            }
          }
          // SARIF 2.1.0 §3.27.10: default level inherits rule defaultConfiguration, else "warning".
          let fallback_level = rule_levels.get(rule_id).unwrap_or(Warning)
          let level = match res_obj.get("level") {
            None | Some(Null) => fallback_level
            Some(String(level_str)) =>
              match Severity::parse(level_str) {
                Some(sev) => sev
                None => {
                  add_diag(
                    diags,
                    "\{res_path}.level",
                    "INVALID_LEVEL",
                    "Unsupported SARIF level '\{level_str}'",
                  )
                  fallback_level
                }
              }
            _ => {
              add_diag(
                diags,
                "\{res_path}.level",
                "INVALID_LEVEL",
                "Field 'level' must be a string",
              )
              fallback_level
            }
          }
          let location = extract_location(res_obj, res_path, diags)
          let suppressions = extract_suppressions(res_obj, res_path, diags)
          let suppressed = !suppressions.is_empty()
          let (fingerprint, has_explicit_fingerprint) = extract_fingerprint(
            res_obj, tool_name, rule_id, location, message,
          )
          run_findings += 1
          if suppressed {
            suppressed_count += 1
          } else {
            match level {
              Error => active_errors += 1
              Warning => active_warnings += 1
              Note => active_notes += 1
              NoneLevel => ()
            }
          }
          findings.push({
            run_index: run_idx,
            tool_name,
            rule_id,
            level,
            message,
            location,
            fingerprint,
            has_explicit_fingerprint,
            suppressed,
            suppressions,
          })
        }
      _ =>
        add_diag(
          diags,
          "\{run_path}.results",
          "INVALID_RESULTS",
          "Field 'results' must be a JSON array",
        )
    }
    runs_out.push({
      tool_name,
      tool_version,
      rule_count,
      finding_count: run_findings,
      active_errors,
      active_warnings,
      active_notes,
      suppressed_count,
    })
  }
  { schema_version, schema_uri, runs: runs_out, findings, diagnostics: diags, }
}
