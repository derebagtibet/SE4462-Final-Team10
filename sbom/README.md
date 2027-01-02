# SBOM / component inventory

- `sbom.json` – updated package list / SBOM after the fix (CycloneDX format).
- Outdated component found: `@campusops/certificates-filter-engine@1.4.2` in
  `application/services/api/package.json`, flagged `advisoryStatus: "review_required"` in
  `pack.student.json`'s SBOM fixture.
- Advisory / problem: the component's report-filter expression evaluator (`evaluateTrainingFilterExpression`)
  walked arbitrary dotted paths and ran an unbounded full-JSON substring scan against every record — no
  allow-list on the field, no bound on expression length. Combined with the flagged/unreviewed component
  version, this is finding **F15** (see `evidence/F15/CASE.md`).
- Resolution: upgraded to `1.4.3`, restricted the evaluator to a single allow-listed field with a bounded
  expression length (≤256 chars, reject otherwise), and marked the advisory resolved in both
  `pack.student.json`'s `sbomFixture` and `sbom/sbom.json` (`advisorySummary`: "Finding F15: upgraded
  1.4.2 -> 1.4.3 and restricted the report-filter expression evaluator to a single allow-listed field with a
  bounded length (no unbounded JSON scan or arbitrary dotted-path traversal)."). `bash tools/test.sh` still
  16/16 after the change.
- Verification: `evidence/F15/after.txt` — `PASS [F15/NEG] SBOM filter-engine advisory resolved + version
  bumped — version=1.4.3 status=resolved`, and `sbom/sbom.json` line 25 shows `"version": "1.4.3"`.
