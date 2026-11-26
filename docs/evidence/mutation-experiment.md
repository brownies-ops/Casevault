# Experiment: can the tools see a missing tenant check?

**Purpose.** Show, with evidence, which assurance technique catches the loss of the most important
control. This is a **deliberate, declared weakening** of the code on throwaway branches. It was never
merged to `main`, and the commits are labelled "EXPERIMENT (never merge)".

| Branch | Commit | Change |
|--------|--------|--------|
| `experiment/mutation-only` | `f4ef295` | **The mutation.** In `cases/access.py`, the client branch of `cases_for_user` changed from `Case.objects.filter(organisation_id=user.organisation_id)` to `Case.objects.all()`, so every client can see every tenant's cases. One line. |
| `experiment/missing-tenant-check` | `10ecbd4` (on top of `f4ef295`) | **Positive control.** One line added to `cases/views.py`, `_ = Case.objects.count()`, a direct model query in a view. It proves the project's custom rules and structural tests *can* fire. |

Both branches were cut from `main` at `ba9187e`. Each was opened as a pull request so CI ran on it.

## Results

| Technique | Detected the missing check? | Evidence |
|-----------|-----------------------------|----------|
| pytest, local (Windows, Python 3.10.11) | **Yes**: 10 of 202 failed | `mutation/1-mutation-pytest.txt` |
| pytest, CI (Linux, Python 3.12.16), `test` job on the `mutation-only` pull request | **Yes**: the same 10 tests failed | CI run for the `experiment/mutation-only` pull request |
| Bandit, local | **No**: "No issues identified" | `mutation/1-mutation-bandit.txt` |
| Bandit, CI `sast` job | **No**: job green | same CI run |
| Semgrep, 152 registry rules (`p/python`, `p/django`) | **No**: job green | same CI run |
| Semgrep, 4 custom rules | **No**: job green. Expected: the rule watches `cases/views.py`, while the mutation is in `cases/access.py`. | same CI run |
| Coverage | Not run on the mutant. The mutated line is still executed by the tests, so line coverage cannot distinguish it from the original. | n/a |
| **Positive control**: pytest structural tests | **Yes**: 12 of 202 failed (the same 10 plus the 2 structural tests that read `views.py`) | `mutation/2-control-pytest.txt` |
| **Positive control**: Semgrep custom rule | **Yes**: 1 blocking finding, `casevault-view-queries-model-directly`, at `cases/views.py` line 53. 156 rules ran (152 community, 4 custom) and nothing else was flagged. | `mutation/ci-semgrep-positive-control.png` |

Other CI jobs (`dependencies`, `secrets`, `deploy-check`) were green on the mutation-only pull request, as expected, since none concerns authorisation.

## The ten failing tests

**A. Another tenant's data was exposed (5 tests).** These views rely on case scoping alone.
- `test_case_detail_matrix[client_a-case_b-404]` and `[client_b-case_a-404]`: returned **200** instead of 404.
- `test_list_only_shows_own_tenant`: the other tenant's case, organisation and assigned analyst appeared in the list.
- `test_search_cannot_reach_another_tenant`: a search returned the other tenant's case title.
- `test_pagination`: page 2 held 7 rows instead of 6, because the other tenant's case was counted.

**B. A second, independent check still refused the action, but with 403 instead of 404 (4 tests).**
- `test_only_managers_can_manage[client_b-case_a-404]` (`case_manage`, `cases/views.py` line 128)
- `test_upload_matrix[client_b-404-0]` (`evidence_upload`, line 216)
- `test_download_matrix[client_b-404]` (`evidence_download`, line 247)
- `test_generate_matrix[client_b-404]` (`report_generate`, line 276)

These tests fail because they demand 404: a 403 would confirm to an attacker that the case exists. The protection itself held.

**C. Detection stopped working (1 test).**
- `test_idor_probe_is_audited`: no `access.denied` event was recorded, because nothing was denied. The audit log held only the login event.

## What leaked, and what held

**Leaked** (read access, from the failing tests): case title, description, organisation name, severity and status, and the assigned analyst's username. The detail page also renders remediation actions, so those were exposed as well. That last point is an inference from the template, since no test asserts it separately.

**Held**, by independent checks: evidence content (403 at lines 216 and 247, so nothing was stored or served), report generation (403 at line 276), approved-report visibility (the organisation check in `reports_visible_to`; those tests passed), case management actions (403 at line 128) and internal notes (role-based, never shown to clients).

## Interpretation

1. **Behaviour caught it; static analysis did not.** The authorisation matrix failed at once; Bandit and 152 registry rules reported nothing. These tools have no model of who may see what, so a missing filter is invisible to them. This is the evidence for F-010.
2. **The flaw is a semantic property**: "a client's query must be restricted to their own organisation". Pattern matching cannot express that without being tailored to one specific mutation, and the custom rule, scoped to `views.py`, rightly does not claim to.
3. **The result reproduces across platforms.** The same 10 tests failed on a Windows workstation (Python 3.10.11) and on GitHub's Linux runner (Python 3.12.16), so the evidence does not depend on one machine.
4. **Defence in depth is validated by evidence, not assumption.** Lines 216 and 247 of `views.py` had been judged unreachable during the coverage review (F-012). Once scoping was removed, they fired. They are live safeguards, and they stopped evidence content and report generation from leaking.
5. **Detection depended on prevention.** The `access.denied` events stopped appearing because the preventive control failed, and viewing a case is not itself audited, so cross-tenant reads left no trace. This led to finding F-017.
6. **Few tests carry the weight.** 10 of 202 (about 5%) stand between this one-line change and a cross-tenant leak. The other 192 pass, so the suite's overall pass count says little about whether authorisation is intact.
7. **The positive control behaves as designed.** A direct `Case.objects` query in a view was caught by two structural tests and by the custom Semgrep rule. The same rules ignore the mutation because it sits in `access.py`, where `Case.objects` is legitimately used.
8. **Impact framing.** For an incident-response platform the case description is the most sensitive asset. Evidence content survived, but exposed case descriptions would still be a serious confidentiality breach.

## Limitations of this experiment
- **One mutant in one function.** A demonstration, not a mutation-testing campaign. Other weakenings (the analyst filter, the manager branch, the report checks) were not tried.
- Only the tools in this project's pipeline were compared.
- Tests that demand 404 count a 403 as a failure. That is deliberate (it prevents an existence oracle), but it means "failed" here does not always mean "data leaked"; group B shows this.
- Results come from one local run and one CI run per state.

## Follow-up
- F-016: the custom rule's include path has been anchored after Semgrep's deprecation warning.
- F-017: decide whether to audit case views and raise an anomaly event for cross-tenant reads.
- Consider requiring the `test` job to pass before anything can merge to `main`, using branch protection where the repository plan allows it. That would have blocked this change structurally.

## Declaration
The weakened code exists only on the two `experiment/...` branches and their pull requests, which were closed without merging. It was never merged to `main` and never deployed.
