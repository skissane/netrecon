# Repository maintenance

Repository maintainers own **Maintenance patches** in Actions.
Use Disable workflow there to stop both jobs, or remove the corresponding trigger to stop one.
Both use only contents read on GitHub-hosted runners, disable checkout credential persistence and setup caching, and upload run artifacts for seven days.
Neither pushes, merges, comments, publishes or needs a deployment environment.

* **tools** runs Tuesday at 06:17 UTC or by manual dispatch on master.
  It checks the latest 100 releases of uv and just, skips prereleases and releases younger than seven days, and only raises versions.
  Review the Dockerfile, project minimum, lock, justfile and workflow pins together.
* **corrections** runs on same-repository Dependabot PRs authored and triggered by the bot.
  It reproduces the bot's package versions from the merge base, aligns direct dependency minimums, formats Python, templates and the justfile, and refreshes actions.lock.
  A different package selection fails the job for manual review.
  A Docker uv change may still need the matching tools patch.

Download the artifact named for the exact checkout SHA.
An empty patch means no changes.
Treat the patch as untrusted, inspect it and check that the branch still points at that SHA.
Run `git apply --check maintenance.patch` then `git apply maintenance.patch` in a clean checkout and run `just check` before proposing changes.
Never feed PR artifacts directly into a privileged job.

## Policy and trial

The taxtracker and exolot workflows separate generation from token-backed pushes.
Keep push and merge automation deferred for independent approval.
A future autofix should require an explicit request by a verified maintainer with write access on a same-repository PR, reject forks and stale heads, and validate the file list in a separate trusted job before a conditional push.
Give only that job contents write, exclude workflow edits and grant no merge authority.
Tool PR creation involving workflows would separately require workflow, contents and pull request write access.

CI runs `just check-workflows`, `just check-checkout-credentials` and `just check-justfile` through `just check`.
See pyproject.toml for the exact omissions.
Existing matrix reports and combined test/build steps replace separate standard jobs.
Publishing and screenshots are outside scope.
Keep check-dependabot deferred pending agreement on standard labels.
No secret export, automated settings enforcement or AI comment workflows are required.

The December 2026 read-only GitHub audit found master unprotected, squash merging and branch deletion enabled and zero deployment environments.
Workflow files reference only the built-in GitHub token and no configured variables.
The integration returned 403 for default workflow permissions and Actions secret and variable inventories.
An administrator can complete the inventory with `gh secret list`, `gh variable list --json name` and `gh api repos/skissane/netrecon/actions/permissions/workflow`.

For a controlled hosted trial, dispatch on master and inspect the next same-repository Dependabot run.
Verify read-only token permissions in job setup, match each artifact to its SHA and inspect the diff.
Confirm ordinary PRs skip both jobs and that branch tips and PR lists remain unchanged.
Disable the workflow if unexpected writes or paths appear.

## GitHub settings

Run `just github-settings-check` from a trusted checkout with GitHub CLI authenticated to skissane/netrecon.
It reads the settings declared in pyproject.toml and exits nonzero for drift or failed reads.
The December 2026 follow-up found all four merge and cleanup settings matched and the main ruleset was missing.
Workflow permissions returned 403 and GitHub withheld security settings, so both groups still need administrator verification.

The main ruleset follows the default branch (master), blocks deletion and force pushes and requires linear history through squash-only PRs.
Admins follow the same rules, with zero required approvals so a sole maintainer can merge after CI passes.
GitHub Actions reported `test` successfully on [ordinary PR #161](https://github.com/skissane/netrecon/actions/runs/49062716918/job/150917839749) and [Dependabot PR #141](https://github.com/skissane/netrecon/actions/runs/49052308814/job/150884011165).
Keep conditional reports and maintenance jobs optional because they can be skipped.

The proposed Actions defaults limit token access to read, disable bot PR approval and require approval for all external fork contributors.
Thirty days of log and artifact retention allows time to investigate failures while limiting storage.
Workflows can still request narrower retention or explicit job permissions.

Merging the declarations leaves GitHub unchanged.
Before applying them, an administrator should rerun the check with repository administration access and share the drift report for separate maintainer review.
Confirm Dependabot alerts and security updates, CodeQL default setup, private vulnerability reporting, secret scanning and push protection are available.
Resolve any access errors and review exceptions for unsupported features in pyproject.toml before proceeding.
After approval, run `just github-settings-ensure` manually on the reviewed master revision and confirm the prompt.
Keep administrative credentials and writes out of CI.
Ensure can stop after partial changes, so rerun the check even after a failure and review remaining drift before retrying.
