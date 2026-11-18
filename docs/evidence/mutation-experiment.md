# Experiment: can the tools see a missing tenant check?

**Purpose.** Show, with evidence, which assurance technique catches the loss of the most
important control. This is a deliberate, declared weakening of the code on a throwaway
branch. **It is never merged to `main`.**

**Branch.** `experiment/missing-tenant-check`

## Steps
1. `git switch -c experiment/missing-tenant-check`
2. In `cases/access.py`, inside `cases_for_user`, change the client branch so it no longer filters by organisation:
   `return Case.objects.filter(organisation_id=user.organisation_id)` becomes `return Case.objects.all()`
3. Run, saving each output: `pytest`, `bandit -r accounts audit cases config -c bandit.yaml`, and Semgrep (CI on a pushed branch, or via Docker).
4. Commit the change on this branch only, so the history records the experiment.
5. `git switch main` and leave the branch unmerged (or delete it after copying the results).

## Results (fill in)
| Technique | Detected the missing check? | Evidence |
|-----------|-----------------------------|----------|
| pytest tenant-isolation matrix | | |
| Bandit | | |
| Semgrep (registry rules) | | |
| Semgrep (custom rules) | | |
| Coverage report | | |

## Interpretation (fill in)
What does this show about relying on scanners for authorisation? What caught it, and why?
