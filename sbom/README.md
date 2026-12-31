# SBOM / component inventory

- `sbom.json` – updated package list / SBOM after the fix.
- Outdated component found: `<package>@<old version>` in `application/services/<service>/package.json`
- Advisory / problem: <what was wrong with it>
- Resolution: upgraded to `<version>` (or replaced / removed) – lockfile updated, `bash tools/test.sh` still 16/16.
- Verification: <command and output file showing the new version is the one actually running>
