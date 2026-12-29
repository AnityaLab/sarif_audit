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
/// Rule, path, severity, and suppression filter configuration.
#derive(Eq, @debug.Debug)
pub(all) struct FilterConfig {
  exclude_suppressed : Bool
  exclude_paths : Array[String]
  include_paths : Array[String]
  allow_rules : Array[String]
  ignore_rules : Array[String]
  min_severity : Severity?
}

///|
/// Default filter preset: excludes SARIF-suppressed findings only.
pub fn FilterConfig::default_active() -> FilterConfig {
  {
    exclude_suppressed: true,
    exclude_paths: [],
    include_paths: [],
    allow_rules: [],
    ignore_rules: [],
    min_severity: None,
  }
}

///|
/// Counters describing how many findings were retained or dropped by filtering.
#derive(Eq, @debug.Debug)
pub(all) struct FilterStats {
  input_count : Int32
  kept_count : Int32
  dropped_suppressed : Int32
  dropped_path : Int32
  dropped_rule : Int32
  dropped_severity : Int32
}

///|
/// Matches a file path against a glob pattern (`**`, `*`, `?`) or directory
/// prefix ending with `/`.
pub fn matches_glob(pattern : String, path : String) -> Bool {
  if pattern.has_suffix("/") {
    return path.has_prefix(pattern)
  }
  let p = pattern.to_array()
  let s = path.to_array()
  let plen = p.length()
  let slen = s.length()
  // Dynamic programming table over (pi, si).
  let dp = Array::make((plen + 1) * (slen + 1), false)
  let cols = slen + 1
  dp[0] = true
  for pi = 0; pi < plen; {
    if pi + 1 < plen && p[pi] == '*' && p[pi + 1] == '*' {
      // `**` matches zero or more characters including `/`.
      let next_pi = if pi + 2 < plen && p[pi + 2] == '/' {
        pi + 3
      } else {
        pi + 2
      }
      for si in 0..<=slen {
        if dp[pi * cols + si] {
          for k in si..<=slen {
            dp[next_pi * cols + k] = true
          }
          // Also allow `**/` at start/middle to match zero directories.
          dp[next_pi * cols + si] = true
        }
      }
      continue next_pi
    } else if p[pi] == '*' {
      // Single `*` matches zero or more non-`/` characters.
      for si in 0..<=slen {
        if dp[pi * cols + si] {
          dp[(pi + 1) * cols + si] = true
          for k = si; k < slen && s[k] != '/'; k = k + 1 {
            dp[(pi + 1) * cols + (k + 1)] = true
          }
        }
      }
      continue pi + 1
    } else {
      for si in 0..<slen {
        if dp[pi * cols + si] &&
          ((p[pi] == '?' && s[si] != '/') || p[pi] == s[si]) {
          dp[(pi + 1) * cols + (si + 1)] = true
        }
      }
      continue pi + 1
    }
  }
  dp[plen * cols + slen]
}

///|
fn matches_any_glob(patterns : Array[String], path : String) -> Bool {
  for pat in patterns {
    if matches_glob(pat, path) {
      return true
    }
  }
  false
}

///|
fn rebuild_run_summaries(
  original_runs : Array[RunSummary],
  findings : Array[Finding],
) -> Array[RunSummary] {
  let out : Array[RunSummary] = []
  for idx, run in original_runs {
    let mut finding_count = 0
    let mut active_errors = 0
    let mut active_warnings = 0
    let mut active_notes = 0
    let mut suppressed_count = 0
    for f in findings {
      if f.run_index == idx {
        finding_count += 1
        if f.suppressed {
          suppressed_count += 1
        } else {
          match f.level {
            Error => active_errors += 1
            Warning => active_warnings += 1
            Note => active_notes += 1
            NoneLevel => ()
          }
        }
      }
    }
    out.push({
      ..run,
      finding_count,
      active_errors,
      active_warnings,
      active_notes,
      suppressed_count,
    })
  }
  out
}

///|
/// Applies suppression, path glob, rule allow/ignore, and minimum-severity
/// filters to `report`, returning a recomputed `AuditReport` and `FilterStats`.
pub fn apply_filters(
  report : AuditReport,
  config : FilterConfig,
) -> (AuditReport, FilterStats) {
  let kept : Array[Finding] = []
  let mut dropped_suppressed = 0
  let mut dropped_path = 0
  let mut dropped_rule = 0
  let mut dropped_severity = 0

  for f in report.findings {
    if config.exclude_suppressed && f.suppressed {
      dropped_suppressed += 1
      continue
    }
    let path = match f.location {
      Some(loc) => loc.uri
      None => ""
    }
    if !config.exclude_paths.is_empty() &&
      matches_any_glob(config.exclude_paths, path) {
      dropped_path += 1
      continue
    }
    if !config.include_paths.is_empty() &&
      !matches_any_glob(config.include_paths, path) {
      dropped_path += 1
      continue
    }
    if !config.allow_rules.is_empty() &&
      !contains_str(config.allow_rules, f.rule_id) {
      dropped_rule += 1
      continue
    }
    if contains_str(config.ignore_rules, f.rule_id) {
      dropped_rule += 1
      continue
    }
    if config.min_severity is Some(min_sev) && !f.level.is_at_least(min_sev) {
      dropped_severity += 1
      continue
    }
    kept.push(f)
  }

  let updated_runs = rebuild_run_summaries(report.runs, kept)
  let filtered : AuditReport = { ..report, runs: updated_runs, findings: kept, }
  let stats : FilterStats = {
    input_count: report.findings.length(),
    kept_count: kept.length(),
    dropped_suppressed,
    dropped_path,
    dropped_rule,
    dropped_severity,
  }
  (filtered, stats)
}
