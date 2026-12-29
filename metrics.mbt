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
/// Active finding frequency breakdown for a single rule / CWE identifier.
#derive(Eq, @debug.Debug)
pub(all) struct RuleFrequency {
  rule_id : String
  count : Int32
  errors : Int32
  warnings : Int32
  notes : Int32
}

///|
/// Per-file hotspot summary ranked by severity-weighted risk score
/// (`error * 10 + warning * 3 + note * 1`).
#derive(Eq, @debug.Debug)
pub(all) struct FileHotspot {
  uri : String
  finding_count : Int32
  weighted_score : Int32
  errors : Int32
  warnings : Int32
  notes : Int32
}

///|
/// Aggregate SARIF quality, coverage, and hotspot analytics.
#derive(Eq, @debug.Debug)
pub(all) struct QualityMetrics {
  total_findings : Int32
  active_findings : Int32
  suppressed_findings : Int32
  location_coverage_pct : Int32
  explicit_fingerprint_pct : Int32
  suppression_rate_pct : Int32
  rule_breakdown : Array[RuleFrequency]
  file_hotspots : Array[FileHotspot]
}

///|
fn pct_rounded(num : Int32, denom : Int32) -> Int32 {
  if denom <= 0 {
    0
  } else {
    (num * 100 + denom / 2) / denom
  }
}

///|
/// Analyzes rule frequency, file risk hotspots, location coverage, explicit
/// fingerprint coverage, and suppression rate across `report`.
pub fn analyze_metrics(report : AuditReport) -> QualityMetrics {
  let total_findings = report.findings.length()
  let mut active_findings = 0
  let mut suppressed_findings = 0
  let mut with_location = 0
  let mut with_explicit_fp = 0

  let rule_map : Map[String, RuleFrequency] = Map([])
  let file_map : Map[String, FileHotspot] = Map([])

  for f in report.findings {
    if f.location is Some(loc) && !loc.uri.is_empty() && loc.start_line > 0 {
      with_location += 1
    }
    if f.has_explicit_fingerprint {
      with_explicit_fp += 1
    }
    if f.suppressed {
      suppressed_findings += 1
      continue
    }
    active_findings += 1
    let (de, dw, dn, score) = match f.level {
      Error => (1, 0, 0, 10)
      Warning => (0, 1, 0, 3)
      Note => (0, 0, 1, 1)
      NoneLevel => (0, 0, 0, 0)
    }
    match rule_map.get(f.rule_id) {
      Some(prev) =>
        rule_map[f.rule_id] = {
          ..prev,
          count: prev.count + 1,
          errors: prev.errors + de,
          warnings: prev.warnings + dw,
          notes: prev.notes + dn,
        }
      None =>
        rule_map[f.rule_id] = {
          rule_id: f.rule_id,
          count: 1,
          errors: de,
          warnings: dw,
          notes: dn,
        }
    }
    if f.location is Some(loc) && !loc.uri.is_empty() {
      match file_map.get(loc.uri) {
        Some(prev) =>
          file_map[loc.uri] = {
            ..prev,
            finding_count: prev.finding_count + 1,
            weighted_score: prev.weighted_score + score,
            errors: prev.errors + de,
            warnings: prev.warnings + dw,
            notes: prev.notes + dn,
          }
        None =>
          file_map[loc.uri] = {
            uri: loc.uri,
            finding_count: 1,
            weighted_score: score,
            errors: de,
            warnings: dw,
            notes: dn,
          }
      }
    }
  }

  let rule_breakdown : Array[RuleFrequency] = []
  for _, v in rule_map {
    rule_breakdown.push(v)
  }
  rule_breakdown.sort_by((a, b) => {
    let c = b.count - a.count
    if c != 0 {
      return c
    }
    let e = b.errors - a.errors
    if e != 0 {
      return e
    }
    a.rule_id.compare(b.rule_id)
  })

  let file_hotspots : Array[FileHotspot] = []
  for _, v in file_map {
    file_hotspots.push(v)
  }
  file_hotspots.sort_by((a, b) => {
    let s = b.weighted_score - a.weighted_score
    if s != 0 {
      return s
    }
    let c = b.finding_count - a.finding_count
    if c != 0 {
      return c
    }
    a.uri.compare(b.uri)
  })

  {
    total_findings,
    active_findings,
    suppressed_findings,
    location_coverage_pct: pct_rounded(with_location, total_findings),
    explicit_fingerprint_pct: pct_rounded(with_explicit_fp, total_findings),
    suppression_rate_pct: pct_rounded(suppressed_findings, total_findings),
    rule_breakdown,
    file_hotspots,
  }
}

///|
/// Serializes `QualityMetrics` to a structured JSON object.
pub fn metrics_json(metrics : QualityMetrics) -> Json {
  Json::object({
    "total_findings": Json::number(metrics.total_findings.to_double()),
    "active_findings": Json::number(metrics.active_findings.to_double()),
    "suppressed_findings": Json::number(metrics.suppressed_findings.to_double()),
    "location_coverage_pct": Json::number(
      metrics.location_coverage_pct.to_double(),
    ),
    "explicit_fingerprint_pct": Json::number(
      metrics.explicit_fingerprint_pct.to_double(),
    ),
    "suppression_rate_pct": Json::number(
      metrics.suppression_rate_pct.to_double(),
    ),
    "rule_breakdown": Json::array(
      metrics.rule_breakdown.map(r => {
        Json::object({
          "rule_id": Json::string(r.rule_id),
          "count": Json::number(r.count.to_double()),
          "errors": Json::number(r.errors.to_double()),
          "warnings": Json::number(r.warnings.to_double()),
          "notes": Json::number(r.notes.to_double()),
        })
      }),
    ),
    "file_hotspots": Json::array(
      metrics.file_hotspots.map(h => {
        Json::object({
          "uri": Json::string(h.uri),
          "finding_count": Json::number(h.finding_count.to_double()),
          "weighted_score": Json::number(h.weighted_score.to_double()),
          "errors": Json::number(h.errors.to_double()),
          "warnings": Json::number(h.warnings.to_double()),
          "notes": Json::number(h.notes.to_double()),
        })
      }),
    ),
  })
}
