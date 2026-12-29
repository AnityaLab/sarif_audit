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
/// Deterministic diff between a baseline SARIF report and a current report.
#derive(Eq, @debug.Debug)
pub(all) struct BaselineDiff {
  new_findings : Array[Finding]
  resolved_findings : Array[Finding]
  unchanged_count : Int32
}

///|
/// Computes a deterministic 64-bit FNV-1a hexadecimal digest of `text`.
/// Useful for producing compact, portable fingerprints across backends.
pub fn fnv1a_hex(text : String) -> String {
  let mut hash : UInt64 = 0xcbf29ce484222325UL
  let prime : UInt64 = 0x100000001b3UL
  for c in text {
    let cp = c.to_int().to_uint64()
    hash = hash ^ (cp & 0xffUL)
    hash = hash * prime
    if cp > 0xffUL {
      hash = hash ^ ((cp >> 8) & 0xffUL)
      hash = hash * prime
    }
  }
  let hex = "0123456789abcdef"
  let sb = StringBuilder()
  for shift in 0..<16 {
    let nibble = ((hash >> (60 - shift * 4)) & 0xfUL).to_int()
    sb.write_char(hex[nibble].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
/// Returns the finding's explicit SARIF fingerprint when present, or a compact
/// deterministic FNV-1a digest of its canonical identity tuple.
pub fn stable_fingerprint(finding : Finding) -> String {
  if finding.has_explicit_fingerprint {
    finding.fingerprint
  } else {
    fnv1a_hex(finding.fingerprint)
  }
}

///|
/// Compares active (non-suppressed) findings between `baseline` and `current`
/// using deterministic fingerprints.
pub fn diff_baseline(
  baseline : AuditReport,
  current : AuditReport,
) -> BaselineDiff {
  let base_fps : Map[String, Bool] = Map([])
  for f in baseline.findings {
    if !f.suppressed {
      base_fps[stable_fingerprint(f)] = true
    }
  }
  let curr_fps : Map[String, Bool] = Map([])
  let new_findings : Array[Finding] = []
  let mut unchanged_count = 0
  for f in current.findings {
    if f.suppressed {
      continue
    }
    let fp = stable_fingerprint(f)
    curr_fps[fp] = true
    if base_fps.contains(fp) {
      unchanged_count += 1
    } else {
      new_findings.push(f)
    }
  }
  let resolved_findings : Array[Finding] = []
  for f in baseline.findings {
    if !f.suppressed && !curr_fps.contains(stable_fingerprint(f)) {
      resolved_findings.push(f)
    }
  }
  { new_findings, resolved_findings, unchanged_count, }
}

///|
/// Evaluates `policy` exclusively on newly introduced findings relative to
/// `baseline`, enabling incremental static-analysis adoption in existing repos.
pub fn evaluate_diff_policy(
  baseline : AuditReport,
  current : AuditReport,
  policy : PolicyConfig,
) -> (BaselineDiff, GateDecision) {
  let diff = diff_baseline(baseline, current)
  let decision = evaluate_findings_against_policy(
    diff.new_findings,
    current.diagnostics,
    policy,
  )
  (diff, decision)
}
