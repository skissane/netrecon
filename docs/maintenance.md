# Repository maintenance

Repository maintainers own **Maintenance patches** in Actions.
Use Disable workflow there to stop both jobs, or remove the corresponding trigger to stop one.
Both use only contents read on GitHub-hosted runners, disable checkout credential persistence and setup caching, and upload run artifacts for seven days.
Neither pushes, merges, comments, publishes or needs a deployment environment.
CI's `dependabot-push` job (see [Dependabot lock corrections](#dependabot-lock-corrections)), [PR Fixes](#pr-fixes), [Bump uv](#bump-uv) and [Claude](#claude-workflows) are the only automated pushes, and [Dependabot merge](#dependabot-merge) is the only automated merge.

* **tools** runs Tuesday at 06:17 UTC or by manual dispatch on master.
  It checks the latest 100 releases of just, skips prereleases and releases younger than seven days, and only raises versions.
  Review the justfile and workflow pins together.
  **Bump uv** handles uv.
* **corrections** runs on same-repository Dependabot PRs authored and triggered by the bot.
  It reproduces the bot's package versions from the merge base, aligns direct dependency minimums, formats Python, templates and the justfile, and refreshes actions.lock.
  A different package selection fails the job for manual review.
  CI's `dependabot-push` already pushes the `pyproject.toml` and `uv.lock` part (see [Dependabot lock corrections](#dependabot-lock-corrections)), so the patch matters for formatting and actions.lock.

Download the artifact named for the exact checkout SHA.
An empty patch means no changes.
Treat the patch as untrusted, inspect it and check that the branch still points at that SHA.
Run `git apply --check maintenance.patch` then `git apply maintenance.patch` in a clean checkout and run `just check` before proposing changes.
Never feed PR artifacts directly into a privileged job.

## Dependabot lock corrections

CI's `dependabot-fix` job runs on PRs whose actor is `dependabot[bot]`.
It re-locks `uv.lock` with the pinned uv from the merge base, syncs the `pyproject.toml` minimums to it, and uploads any commit as a Git bundle.
It holds no write-capable token, as `uv lock` may run a bumped sdist's build backend.
`dependabot-push` runs nothing from the branch: it checks that the bundle is one commit on the PR head changing only `pyproject.toml` and `uv.lock`, and pushes it with a lease.
When it pushes, that run's `test`, `screenshots` and `exolot` are skipped, and the run the push triggers checks the fixed commit.

The push uses `DEPENDABOT_FIX_TOKEN`, which must be a Dependabot secret (Settings → Secrets and variables → Dependabot), as Dependabot's runs get no Actions secrets.
Use a fine-grained personal access token for this repository with Contents read and write only, without Workflows, so a bundle can't change workflows.
A `GITHUB_TOKEN` push would trigger no CI run.
Without the secret, `dependabot-push` fails and the PR keeps failing `just requirements-check` until fixed by hand.

## Labels and dependency updates

The inventory keeps all 20 existing labels, including the phase and decision labels.
Use the new type, concern, size and priority labels for triage.
Before applying changes, run `uv run --only-group repoutils repoutils labels check --strict --fail-on-unexpected`.
The initial review found 14 missing labels and no changes needed to existing labels.
After approval, a maintainer with issues write access should run `uv run --only-group repoutils repoutils labels ensure` and repeat the check.
Until then GitHub skips the missing `type:maintenance` label on dependency PRs.

Dependabot checks uv packages, GitHub Actions and Docker images weekly with a seven-day cooldown.
All three request `dependencies` and `type:maintenance` in place of automatic ecosystem labels.
The only exception to version updates is the uv image, which **Bump uv** updates with the other uv pins.
If the **tools** job is disabled, run `bash .github/update-tools.sh JUST_VERSION` with the chosen stable version.

## PR Fixes

Comment `/autofix` on a pull request to merge its base branch in, run `just fix` and push the result.
Only the repository owner's comment counts (`author_association` `OWNER`, or `MEMBER` were the repository an organization's), and the comment must be only `/autofix`, give or take whitespace, optionally followed by a `---` line and a footer.
It works on any same-repository PR, Dependabot's included.
It fails for a closed or fork PR, and a branch that changed since the run started gets nothing pushed.

* `autofix-comment.yml` runs on master's copy and runs nothing from the branch.
  Its `autofix-start` action dispatches `fix.yml` on the PR's branch, waits for it and then dispatches `fix-push.yml` on master.
  If the branch's `actions.lock` is incomplete, GitHub refuses to start `fix.yml`, so its `relock` job relocks the branch with no write-capable token and its `retry` job pushes that and starts again.
* `fix.yml` (**PR Fixes**) runs on the PR's branch with no secrets and a read-only `GITHUB_TOKEN`.
  It merges the base branch (failing on conflicts except in `uv.lock` and `actions.lock`, which it relocks), runs `just sync` and `just fix`, and uploads the new commits as a Git bundle.
  It runs on the branch, not master, because its code can write to the Actions cache of the run's ref.
  It can also be run by hand (Actions → PR Fixes → Run workflow, on the PR's branch).
* `fix-push.yml` (**PR Fixes Push**) always runs master's copy and runs nothing from the branch.
  Its `resolve` job checks the fix run against the PR, its `push` job checks the bundle holds at most a merge of the base and one commit changing nothing under `.github/workflows` except `actions.lock`, and pushes it with a lease, and its `report` job comments the outcome on the PR.

It pushes with `AUTOFIX_TOKEN` in the `autofix` environment, which only master can deploy to, as a `GITHUB_TOKEN` push would trigger no CI run.

Setup:

1. Create a fine-grained personal access token for this repository with Contents and Workflows read and write (Workflows only so the push can change `actions.lock`).
2. Create the `autofix` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `AUTOFIX_TOKEN`.

A branch made before `fix.yml` was on master has to merge master in before `/autofix` can run on it.

## Bump uv

**Bump uv** (`bump-uv.yml`) runs Monday at 06:23 UTC, four hours after Dependabot's weekly uv run, or by manual dispatch on master.
It opens a PR raising `[tool.uv] required-version`, every uv pin in the workflows, the Dockerfile's uv image and `uv.lock` to the uv version Dependabot's newest uv run used.
It does nothing if uv is already at that version or that version's PR is open.
Its `bump` job re-locks with only a read-only `GITHUB_TOKEN` and hands `uv.lock` on as an artifact.
Its `push` job opens the PR with `UV_BUMP_TOKEN` in the `uv-bump` environment, which only master can deploy to.

Setup:

1. Create a fine-grained personal access token for this repository with Contents, Pull requests and Workflows read and write.
2. Create the `uv-bump` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `UV_BUMP_TOKEN`.

To bump by hand, run `uv run --only-group repoutils repoutils dependabot-uv bump --version UV_VERSION`.

## Dependabot merge

**Dependabot merge** (`dependabot-merge.yml`) runs only by manual dispatch on master.
It syncs each open Dependabot PR with master and squash-merges them one at a time, with repoutils' `dependabot-merge` action.
It skips a PR with conflicts, unresolved review threads or failed checks, and stops if a check on master fails.
Dispatch it with `dry-run` first to see which PR it would act on.
When Dependabot won't rebase a PR, it runs [PR Fixes](#pr-fixes) on it to merge master in.
It merges with `DEPENDABOT_MERGE_TOKEN` in the `dependabot-merge` environment, which only master can deploy to.
The main ruleset has no bypass, so the token's merges meet the same rules as a manual merge.

Setup:

1. Create a fine-grained personal access token for this repository with Contents, Pull requests, Workflows and Actions read and write.
2. Create the `dependabot-merge` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `DEPENDABOT_MERGE_TOKEN`.

Under [#135](https://github.com/skissane/netrecon/issues/135), maintainers still need to verify that sjktools/repoutils includes this repository in DOWNSTREAM_REPOS and opens a working coordinated update.
Until then, review Dependabot proposals for the package and actions together in one PR, refresh uv.lock and actions.lock and run `just check-pins`.
Expect `just check-dependabot` to report two missing ignores.
Once a downstream PR demonstrates coverage, ignore `repoutils` under uv and `sjktools/repoutils*` under GitHub Actions, remove the dependency omission in pyproject.toml and add `check-dependabot` to `just check`.

## Claude workflows

Start a comment, review or new issue's body with `@claude` to have Claude act on it (`claude.yml`), or with `@claude review` on a pull request for a review (`claude-code-review.yml`).
`repoutils claude-route` sends each request to exactly one of them; `@claude` quoted mid-sentence starts nothing.
Claude can read the checkout and CI results and run `git diff`, `git log` and `git show`, but no other command (`--permission-mode acceptEdits` denies them, where the action's default auto mode could approve one), and the commands it runs get no secrets.
`claude.yml` commits and pushes through the Claude GitHub App, which acts only for users with write access.
A review can't: `claude-code-review.yml` denies `git add`, `commit`, `push` and `rm`.
Both append the [privacy rules](../AGENTS.md#privacy-this-is-a-public-repository-about-a-private-network) to Claude's system prompt.
A same-repository PR that changes either workflow runs its own copy as a self-test and posts the report as a comment.

Setup:

1. Install the [Claude GitHub App](https://github.com/apps/claude) on this repository.
2. Run `claude setup-token` and add the token as the Actions secret `CLAUDE_CODE_OAUTH_TOKEN`.
   It bills the Claude subscription, not the API.

## Inspect Secrets

**Inspect Secrets** (`inspect-secrets.yml`) runs only by manual dispatch on master.
It runs repoutils' `inspect-secrets` action once for the repository's secrets and once for each environment `[tool.repoutils.secrets]` lists.
Its job summary shows each GitHub token's type, owner, expiry and SHA-256 prefix, never the value.
It fails if GitHub rejects a token or one expires within 14 days, and warns about secrets a job gets that `pyproject.toml` doesn't list.
Dependabot secrets such as `DEPENDABOT_FIX_TOKEN` can't be inspected, as only Dependabot's runs get them.

`just inspect-secrets` dispatches it with the secret names at each level and prints the summary.
It needs a token with Actions write access, such as `gh auth login`'s.
Started from the Actions page instead, it can't tell an environment's own secrets from inherited ones.

## Export Secrets

**Export Secrets** (`export-secrets.yml`) runs only by manual dispatch on master.
It backs up the secrets `[tool.repoutils.secrets]` lists, once for the repository and once for each environment, as TOML encrypted with [age](https://age-encryption.org) to the SSH key the Actions variable `SECRETS_EXPORT_KEY` names.
The variable is `USER/SHA256:FINGERPRINT`: the key of that GitHub user's with that fingerprint, as `ssh-keygen -l` prints it.
Each job uploads its file as an artifact kept for one day.
Dependabot secrets such as `DEPENDABOT_FIX_TOKEN` can't be exported, as only Dependabot's runs get them.

Anyone signed in to GitHub can download this public repository's artifacts, so delete each export once downloaded.
`just export-secrets` dispatches the workflow, decrypts the export with your SSH key, prints it and deletes the artifacts.
It needs a token with Actions write access, such as `gh auth login`'s.

CI's `secrets-export` job round-trips made-up secrets through the pinned age and the `SECRETS_EXPORT_KEY` key, so a broken pin or a wrong key shows up before a backup is needed.
It requires the variable on master and same-repository PRs, and fails there until it is set.
`just secrets-export-test` runs the same check locally with `age` on the PATH; `just ci` leaves it out, as it needs `age`.

## Policy and trial

The taxtracker and exolot workflows separate generation from token-backed pushes, as `dependabot-fix` with `dependabot-push` and **Bump uv**'s `bump` with `push` do here.
**Dependabot merge** runs no code from the repository, so it needs no such split.
Keep other push and merge automation deferred for independent approval.
[PR Fixes](#pr-fixes) splits them likewise: it runs only on an explicit `/autofix` from the owner on a same-repository PR, rejects stale heads, and validates the bundle's commits and file list in master's `fix-push.yml` before a leased push.
Only that push job holds a write token, and it has no merge authority.
`AUTOFIX_TOKEN` needs Workflows write for `actions.lock` alone, so the job refuses any other change under `.github/workflows`.
Tool PR creation involving workflows requires workflow, contents and pull request write access, which only `UV_BUMP_TOKEN` and `DEPENDABOT_MERGE_TOKEN` have.

CI runs `just check-workflows`, `just check-checkout-credentials` and `just check-justfile` through `just check`.
See pyproject.toml for the exact omissions.
Existing matrix reports and combined test/build steps replace separate standard jobs.
Publishing and screenshots are outside scope.
No automated settings enforcement is required.

The December 2026 read-only GitHub audit found master unprotected, squash merging and branch deletion enabled and zero deployment environments.
At that time, workflow files referenced only the built-in GitHub token and no configured variables.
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
