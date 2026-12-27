# Repository maintenance

Dependabot PRs are corrected in two ways.
CI's `dependabot-push` job pushes the `pyproject.toml` minimums and `uv.lock` without being asked (see [Dependabot lock corrections](#dependabot-lock-corrections)).
For formatting or a stale `actions.lock`, comment `/autofix` on the PR (see [PR Fixes](#pr-fixes)).

`dependabot-push`, [PR Fixes](#pr-fixes), [Bump uv](#bump-uv), [Bump just](#bump-just), [Bump GitHub releases](#bump-github-releases) and [Claude](#claude-workflows) are the only automated pushes, and [Dependabot merge](#dependabot-merge) is the only automated merge.

## Dependabot lock corrections

CI's `dependabot-fix` job runs on PRs whose actor is `dependabot[bot]`.
It re-locks `uv.lock` with the pinned uv from the merge base, syncs the `pyproject.toml` minimums to it, and uploads any commit as a Git bundle.
It holds no write-capable token, as `uv lock` may run a bumped sdist's build backend.
`dependabot-push` runs nothing from the branch: it checks that the bundle is one commit on the PR head changing only `pyproject.toml` and `uv.lock`, and pushes it with a lease.
When it pushes, that run's `test`, `check-and-build`, `coverage`, `screenshots` and `exolot` are skipped, and the run the push triggers checks the fixed commit.
If the push fails, `check-and-build` fails, as the tests were skipped.

The push uses `DEPENDABOT_FIX_TOKEN`, which must be a Dependabot secret (Settings → Secrets and variables → Dependabot), as Dependabot's runs get no Actions secrets.
Use a fine-grained personal access token for this repository with Contents read and write only, without Workflows, so a bundle can't change workflows.
A `GITHUB_TOKEN` push would trigger no CI run.
Without the secret, `dependabot-push` fails and the PR keeps failing `check-and-build` until fixed by hand.

## Container image

On pushes to master, CI's `check-and-build` job builds the image, smoke-tests it and saves it as the one-day artifact `docker-image`.
Its `publish` job pushes that same image to `ghcr.io/skissane/netrecon` as `sha-<commit>` and `latest`, and runs nothing from the repository beside its `packages: write` token.
If `check-and-build` fails on master, that commit gets no image and can't be installed without `--build`.

Pushing a `v*` tag runs `image.yml`, which adds the version (`v1.2.3` becomes `1.2.3`) to the commit's `sha-<commit>` image without rebuilding it.
It fails if CI hasn't published that image, so tag a commit on master, and re-run the workflow if the tag came before CI finished.

## Deploy

CI's `deploy` job runs after `publish` on master and asks netrecon to upgrade to the commit, as described in the README's [Deploying from CI](../README.md#deploying-from-ci).
It runs only the standard-library `install/ci_deploy.py` on the runner's Python, with a sparse checkout, and has only `contents: read`.
It reaches netrecon with a Cloudflare Access service token in the `deploy` environment, which only master can deploy to.
Jobs queue, so an older commit's finds master moved on and passes.

Setup:

1. Create the `deploy` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
2. Run `uv run netrecon-cf apply --ssh HOST --deploy`, which passes the token to netrecon on `HOST`, then adds `DEPLOY_HOSTNAME`, `DEPLOY_CLIENT_ID` and `DEPLOY_CLIENT_SECRET` to that environment.

## Labels and dependency updates

pyproject.toml declares every label, including the phase and decision labels, and all of them exist on GitHub.
Use the type, concern, size and priority labels for triage.
To change a label, change its declaration and run `uv run --only-group repoutils repoutils labels check --strict --fail-on-unexpected` to see the drift.
After merging, a maintainer with issues write access runs `uv run --only-group repoutils repoutils labels ensure` and repeats the check.

Dependabot checks uv packages, GitHub Actions and Docker images weekly with a seven-day cooldown.
All three request `dependencies` and `type:maintenance` in place of automatic ecosystem labels.
Version updates skip three dependencies whose pins must move together:

* The uv image, which **Bump uv** updates with the other uv pins.
* repoutils and its actions, which its Bump downstream workflow updates at each release.
* exolot and its `analyze` action, which no workflow here updates.
  To bump it, change the action's ref in `ci.yml`, run `uv lock --upgrade-package exolot`, raise the minimum in `pyproject.toml` and run `just actions-lock`.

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

## Bump just

**Bump just** (`bump-just.yml`) runs Monday at 06:41 UTC, or by manual dispatch on master.
It opens a PR raising the justfile's `minimum-version` and every just pin in the workflows to just's newest minor release that is at least seven days old.
It does nothing if there is no such release or that version's PR is open.
It opens the PR with `JUST_BUMP_TOKEN` in the `just-bump` environment, which only master can deploy to.
To bump by hand, run `uv run --only-group repoutils repoutils just-version bump`.
After merging a bump, upgrade your local just, as the justfile refuses an older one.

Setup:

1. Create a fine-grained personal access token for this repository with Contents, Pull requests and Workflows read and write.
2. Create the `just-bump` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `JUST_BUMP_TOKEN`.

## Bump GitHub releases

**Bump GitHub releases** (`bump-github-releases.yml`) runs Monday at 07:17 UTC, or by manual dispatch on master.
It opens a PR when awatcher, which `install/aw_setup.py` installs on desktops, has a newer release at least seven days old.
The PR changes the pins in `install/awatcher-pins.toml` and the download URL and SHA-256 digest in `aw_setup.py`.
It does nothing if there is no such release or that release's PR is open.
If you close the PR and keep its branch, later runs fail until there is a newer release; if you delete the branch, the next run opens the PR again.
CI doesn't download awatcher, so before merging, run the PR's `aw_setup.py` on a desktop.
It opens the PR with `RELEASES_BUMP_TOKEN` in the `github-releases-bump` environment, which only master can deploy to.
To bump by hand, run `just github-releases-bump`.

Setup:

1. Create a fine-grained personal access token for this repository with Contents and Pull requests read and write.
2. Create the `github-releases-bump` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `RELEASES_BUMP_TOKEN`.

## Dependabot merge

**Dependabot merge** (`dependabot-merge.yml`) runs only by manual dispatch on master.
It syncs each open Dependabot PR with master and squash-merges them one at a time, with repoutils' `dependabot-merge` action.
It skips a PR with conflicts, unresolved review threads or failed checks, and stops if a check on master fails.
Dispatch it with `dry-run` first to see which PR it would act on.
When Dependabot won't rebase a PR, it runs [PR Fixes](#pr-fixes) on it to merge master in.
It merges with `DEPENDABOT_MERGE_TOKEN` in the `dependabot-merge` environment, which only master can deploy to.
The token's owner is an admin, who can bypass the main ruleset on a PR, so the action's own checks are the gate.

Setup:

1. Create a fine-grained personal access token for this repository with Contents, Pull requests, Workflows and Actions read and write.
2. Create the `dependabot-merge` environment with deployment branches limited to master (`just github-settings-ensure` does this from `pyproject.toml`).
3. Add the token to that environment as `DEPENDABOT_MERGE_TOKEN`.

This repository is in sjktools/repoutils' `DOWNSTREAM_REPOS`, so a repoutils release opens a PR here bumping the package, its action references, `uv.lock` and `actions.lock` together.
Dependabot ignores `repoutils` and `sjktools/repoutils*` for that reason, and `just check-dependabot` (in `just check`) checks it does.

## Claude workflows

Start a comment, review or new issue's body with `@claude` to have Claude act on it (`claude.yml`), or with `@claude review` on a pull request for a review (`claude-code-review.yml`).
`repoutils claude-route` sends each request to exactly one of them; `@claude` quoted mid-sentence starts nothing.
Both run repoutils' `claude-code` action, which holds the options that repoutils' standard workflows share.
Claude can read the checkout and CI results and run `git diff`, `git log` and `git show`.
The action's default auto mode may approve other commands, and the commands it runs get no secrets.
Both can commit and push through the Claude GitHub App, which acts only for users with write access.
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

Every push with a personal access token keeps generation apart from the write: CI's `dependabot-fix` and `dependabot-push`, **Bump uv**'s `bump` and `push`, and [PR Fixes](#pr-fixes)' `fix.yml` and `fix-push.yml`.
The job that holds the token runs nothing from the branch it writes to.
The Claude workflows push through the Claude GitHub App instead, and only for users with write access.
**Dependabot merge**, **Bump just** and **Bump GitHub releases** run no code from the repository, so they need no such split.
`/autofix` acts only on an explicit comment from the owner on a same-repository PR, and [PR Fixes](#pr-fixes) rejects stale heads and validates the bundle's commits and file list in master's `fix-push.yml` before a leased push.
`AUTOFIX_TOKEN` needs Workflows write for `actions.lock` alone, so the job refuses any other change under `.github/workflows`.
Only `UV_BUMP_TOKEN`, `JUST_BUMP_TOKEN`, `RELEASES_BUMP_TOKEN` and `DEPENDABOT_MERGE_TOKEN` can open or merge PRs; `AUTOFIX_TOKEN` and `DEPENDABOT_FIX_TOKEN` only push to an open PR's branch.
Every push or merge token is a fine-grained personal access token for this repository alone, held in an environment only master can deploy to, except `DEPENDABOT_FIX_TOKEN`, which has to be a Dependabot secret.
Add any new push or merge automation in its own PR, so its permissions get their own review.

CI runs `just check-workflows`, `just check-checkout-credentials` and `just check-justfile` through `just check`.
See pyproject.toml for the exact omissions.
Publishing to PyPI is outside scope.

To trial a workflow once its token is set up, trigger it as its section describes: dispatch **Bump uv**, **Bump just** or **Bump GitHub releases** on master, **Dependabot merge** on master with `dry-run` first, `/autofix` on a PR, and wait for a Dependabot PR for `dependabot-push`.
Check the `GITHUB_TOKEN` permissions in job setup, the job summary, and that only the expected branch or PR changed.
`just inspect-secrets` checks that every declared token except `DEPENDABOT_FIX_TOKEN` is valid and not about to expire.

## GitHub settings

Run `just github-settings-check` from a trusted checkout with GitHub CLI authenticated to skissane/netrecon with administration access.
It reads the settings declared in pyproject.toml and exits nonzero for drift or failed reads.
The declarations were applied with `just github-settings-ensure` in December 2026, and the check passes.

The main ruleset follows the default branch (master), blocks deletion and force pushes, and allows changes only through squash-merged PRs.
It requires no approvals, so a sole maintainer can merge after CI passes.
Admins can bypass it to merge a PR, but can't push to master directly.
CI's `check-and-build` and `coverage` jobs are required.
`check-and-build` fails unless `test` succeeded, so `test` isn't required separately.
Keep conditional jobs, such as the reports, optional because they can be skipped.

The Actions defaults limit token access to read, disable bot PR approval and require approval for all external fork contributors.
Thirty days of log and artifact retention allows time to investigate failures while limiting storage.
Workflows can still request narrower retention or explicit job permissions.

To change a setting, change its declaration in a PR and review the drift `just github-settings-check` reports.
After merging, run `just github-settings-ensure` manually on the reviewed master revision and confirm the prompt.
Keep administrative credentials and writes out of CI.
Ensure can stop after partial changes, so rerun the check even after a failure and review remaining drift before retrying.
