# How to restore PR #457 branch (one-click upload)

The branch tip was corrupted. The fixed files are packaged for upload.

## Steps (GitHub website only — no terminal)

1. Open this branch:
   https://github.com/ununto/skillshield/tree/add-bengali-sg001

2. Use **Add file → Upload files**:
   https://github.com/ununto/skillshield/upload/add-bengali-sg001

   Upload these three paths from the restore zip (same paths):
   - `CHANGELOG.md`
   - `src/skillshield/rules.py`
   - `tests/test_skillshield.py`

3. Delete temporary junk if present:
   - `RESTORE.md`, `SIZE_TEST.txt`, `CHUNK_TEST.txt`, `RESTORE_INSTRUCTIONS.md`
   - `src/skillshield/_parts/`

4. Rename the PR title to:
   `feat(rules): add Bengali prompt injection detection for SG-001`
   at https://github.com/skillshield-hq/skillshield/pull/457

## What the fix contains

- Hardened Bengali SG-001 patterns (lookaround boundaries, negation guard, no slow regex, danda support)
- CHANGELOG only under Unreleased, credited `(#194, by @ununto)`
- Tests: danda, negations, near-misses, line numbers, linearity (21/21 green)
