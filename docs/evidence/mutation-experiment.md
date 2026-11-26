# Experiment: can the tools see a missing tenant check?

**Purpose.** Show, with evidence, which assurance technique catches the loss of the most important
control. This is a **deliberate, declared weakening** of the code on a throwaway branch. It was never
merged to `main`, and the branch carries "EXPERIMENT (never merge)" in its commit messages.

**Branch:** `experiment/missing-tenant-check` (cut from `main` at `ba9187e`)

| Commit | Change |
|--------|--------|
| `f4ef295` | **The mutation.** In `cases/access.py`, the client branch of `cases_for_user` changed from `Case.objects.filter(organisation_id=user.organisation_id)` to `Case.objects.all()`, so every client can see every tenant's cases. One line. |
| `10ecbd4` | **Positive control.** One line added to `cases/views.py` that queries `Case.objects` directly, to prove the project's custom rules and structural tests *can* fire. |

## Method
Each state was checked out by commit and the tools run against it, with output saved in `docs/evidence/mutation/`.
The app itself was unchanged apart from these lines, so the mutated code looks entirely normal.

## Results

| Technique | Detected the missing check? | Evidence |
|-----------|-----------------------------|----------|
| pytest (full suite) | **Yes**: 10 of 202 tests failed, 192 passed | `mutation/1-mutation-pytest.txt` |
| Bandit | **No**: "No issues identified" | `mutation/1-mutation-bandit.txt` |
| Coverage | Not run on the mutant. The mutated line is still executed by the tests, so line coverage cannot distinguish it from the original. | n/a |
| Semgrep, registry rules (CI `sast` job) | [pending: CI run on the mutation commit alone] | |
| Semgrep, custom rules (CI `sast` job) | [pending: expected No, because the mutation is in `access.py` and the custom rule watches `views.py`] | |
| **Positive control**: pytest structural tests | **Yes**: 12 of 202 failed (the same 10 plus the two structural tests that read `views.py`) | `mutation/2-control-pytest.txt` |
| **Positive control**: Semgrep custom rule | [pending: confirm `sast` red names `casevault-view-queries-model-directly`] | |

Distribution of the 10 failures by test file: `test_tenant_isolation.py` 3, `test_search.py` 2,
`test_case_workflow.py` 2, `test_evidence.py` 2, `test_reports.py` 1.

## Interpretation

1. **Behaviour caught it; static analysis did not.** The authorisation test matrix failed immediately,
   while Bandit reported nothing. Bandit has no model of who may see what, so a missing filter is
   invisible to it. This is the evidence for finding F-010.
2. **The flaw lives in a semantic property**: "a client's query must be restricted to their own
   organisation". Pattern matching cannot express that without being tailored to one specific mutation.
3. **Detection rests on a small number of tests**: 10 of 202 (about 5%) stand between this change and
   a cross-tenant leak. The remaining 192 pass, which is why the suite's overall pass count says little
   about whether authorisation is intact.
4. **The failures span five test files** because tenant scoping is shared infrastructure. A regression
   there is noticed from several independent directions (cases, search, evidence, reports), not by
   one test.
5. **Positive control.** Adding a direct `Case.objects` query to a view was caught by two structural
   tests, showing that the project's own rules fire when a flaw sits where they look. The mutation
   was invisible to the same rules because it sits in `access.py`, where `Case.objects` is legitimately used.
6. [To complete from the failing test names: which checks beyond the case filter (evidence and report
   permission functions) still blocked access once scoping was removed, and what status code they
   returned. This shows defence in depth, and a 403 in place of a 404 also shows what the mutation
   would have revealed.]

## Limitations of this experiment
- **One mutant in one function.** This is a demonstration, not a mutation-testing campaign. Other
  weakenings (the analyst filter, the manager branch, the report checks) were not tried.
- The comparison covers only the tools in this project's pipeline.
- Results are from a single run per state, on one machine plus GitHub's runners.

## Declaration
The weakened code exists only on `experiment/missing-tenant-check` (and its pull request, closed
without merging). It was never merged to `main` and was never deployed.
