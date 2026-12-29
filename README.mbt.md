# `anityalab/sarif_audit`

Deterministic, zero-external-dependency **SARIF 2.1.0** static-analysis validator, CI policy gate, baseline differ, multi-scanner merger, quality metrics analyzer, and Markdown / GitHub Actions / CodeClimate report generator in pure MoonBit.

纯 MoonBit 实现的零外部依赖 **SARIF 2.1.0** 静态分析报告校验器、CI 策略门禁、基线差异比对、多扫描器合并、质量指标分析与多格式报告生成工具库（支持 `wasm-gc` / `wasm` / `js` / `native` 全后端）。

## Capabilities / 核心能力

1. **Strict SARIF 2.1.0 Parser & Validator (`sarif_audit.mbt`)**: Fault-tolerant JSON parsing with structural and semantic validation (`version == "2.1.0"`, `runs`, `tool.driver.name`, rule `defaultConfiguration.level` inheritance, `message.text`/`markdown`, 1-based `startLine`/`startColumn` bounds, `suppressions[]`, and JSON-path diagnostics).
2. **Configurable CI Policy Gate (`policy.mbt`)**: Enforces `max_errors`, `max_warnings`, `max_notes`, `fail_on` minimum severity floor, `blocked_rules`, `ignored_rules`, and per-rule `rule_overrides` (severity escalation/downgrade).
3. **Deterministic Fingerprinting & Baseline Differ (`fingerprint.mbt`)**: Uses SARIF `partialFingerprints`/`fingerprints` with a portable 64-bit FNV-1a fallback to classify `new`, `resolved`, and `unchanged` findings and gate PRs strictly on newly introduced regressions (`evaluate_diff_policy`).
4. **Suppression & Path/Rule Glob Filter (`filter.mbt`)**: Supports SARIF suppression filtering, directory prefixes (`vendor/`), `*`, `**`, `?` glob path matching, rule allow/ignore lists, and minimum severity filtering with exact drop statistics.
5. **Multi-Run / Multi-File SARIF Merger (`merge.mbt`)**: Merges outputs from multiple scanners (e.g., Semgrep + CodeQL + Trivy), coalesces matching `(tool_name, tool_version)` runs, deduplicates findings by fingerprint, and optionally escalates severity on conflict.
6. **Multi-Format CI Exporters (`report.mbt`, `annotations.mbt`, `codeclimate.mbt`, `metrics.mbt`)**:
   - GitHub-flavored Markdown PR-comment / step-summary tables & compact JSON summary
   - GitHub Actions workflow command annotations (`::error`, `::warning`, `::notice` with spec-compliant escaping)
   - CodeClimate / GitLab Code Quality JSON (`gl-code-quality-report.json`)
   - Rule frequency breakdown, severity-weighted file hotspot ranking, and SARIF coverage metrics

## Quick Start / 快速上手

```mbt check
///|
test "readme quickstart validate merge diff and gate" {
  let baseline_sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
    #|    "results": [{
    #|      "ruleId": "STYLE-01",
    #|      "level": "warning",
    #|      "message": { "text": "Legacy warning" },
    #|      "partialFingerprints": { "primaryLocationLineHash": "fp-legacy" }
    #|    }]
    #|  }]
    #|}
  let current_sarif =
    #|{
    #|  "version": "2.1.0",
    #|  "runs": [{
    #|    "tool": { "driver": { "name": "Semgrep", "version": "1.95.0" } },
    #|    "results": [
    #|      {
    #|        "ruleId": "STYLE-01",
    #|        "level": "warning",
    #|        "message": { "text": "Legacy warning" },
    #|        "partialFingerprints": { "primaryLocationLineHash": "fp-legacy" }
    #|      },
    #|      {
    #|        "ruleId": "CWE-89",
    #|        "level": "error",
    #|        "message": { "text": "SQL injection sink" },
    #|        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/db.mbt" }, "region": { "startLine": 42, "startColumn": 5 } } }],
    #|        "partialFingerprints": { "primaryLocationLineHash": "fp-sqli" }
    #|      }
    #|    ]
    #|  }]
    #|}
  let base = @sarif_audit.parse_and_validate(baseline_sarif)
  let curr = @sarif_audit.parse_and_validate(current_sarif)
  let (diff, decision) = @sarif_audit.evaluate_diff_policy(
    base,
    curr,
    @sarif_audit.PolicyConfig::strict(),
  )
  inspect(base.is_valid(), content="true")
  inspect(diff.new_findings.length(), content="1")
  inspect(decision.passed, content="false")
  let annotations = @sarif_audit.render_github_annotations_from_findings(
    diff.new_findings,
  )
  inspect(
    annotations[0],
    content="::error file=src/db.mbt,line=42,col=5,title=Semgrep (CWE-89)::SQL injection sink",
  )
}
```

## Build, Test & Run Demo / 构建与测试

```sh
# Format and static check with warnings denied
moon fmt && moon check --deny-warn

# Run full test suite (including README doctests) across all 4 MoonBit backends
moon test --deny-warn --target wasm-gc
moon test --deny-warn --target wasm
moon test --deny-warn --target js
moon test --deny-warn --target native

# Run the end-to-end CLI pipeline demo
moon run cmd/main
```

## Module Layout / 模块结构

| File | Responsibility |
| :--- | :--- |
| `types.mbt` | Core SARIF 2.1.0 domain types (`Severity`, `PhysicalLocation`, `Suppression`, `Finding`, `RunSummary`, `AuditReport`) |
| `sarif_audit.mbt` | Fault-tolerant JSON parser and strict SARIF 2.1.0 schema/semantic validator |
| `policy.mbt` | Severity normalization, rule overrides, `fail_on` floor, and CI policy gate evaluator |
| `fingerprint.mbt` | Portable 64-bit FNV-1a fingerprinting, baseline differ, and diff-only gate evaluator |
| `filter.mbt` | SARIF suppression awareness, `*`/`**`/`?` glob path filter, and rule allow/ignore engine |
| `merge.mbt` | Multi-run & multi-file SARIF log merger with fingerprint deduplication and severity escalation |
| `report.mbt` | Deterministic Markdown PR-comment table renderer and compact JSON summary exporter |
| `annotations.mbt` | GitHub Actions workflow command annotation emitter (`::error`/`::warning`/`::notice`) |
| `codeclimate.mbt` | CodeClimate / GitLab Code Quality JSON (`gl-code-quality-report.json`) exporter |
| `metrics.mbt` | Rule/CWE frequency breakdown, severity-weighted file hotspot ranking, and coverage analytics |
| `cmd/main/main.mbt` | Runnable CLI demonstrating the complete multi-scanner audit pipeline |

## License

Apache-2.0 — see [LICENSE](./LICENSE).
