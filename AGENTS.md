# AGENTS.md

This file provides guidance to AI coding assistants working with code in this repository.

**`CLAUDE.md` is a symlink to this file**, not a separate file.
Always edit `AGENTS.md` directly.

This file and `README.md` are written one sentence per line, not wrapped at a fixed width (`just sentence-per-line-check` enforces it).
Put each new sentence on its own line and don't rewrap neighbouring lines.

## Privacy: this is a public repository about a private network

The tool is developed against a real home network, but nothing from that network may ever be committed.
This applies to code, tests, fixtures, documentation, commit messages, PR descriptions and issue comments.

- Never commit real MAC addresses, IP addresses or prefixes, hostnames, mDNS or NetBIOS names, device or owner names, or raw output from scanning a real network.
- Fixtures and examples use the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `2001:db8::/32`, and made-up MACs, preferably locally administered ones such as `02:00:5e:00:00:01`.
- Nothing about a particular network may be a default in code, Compose files or documentation: values come from detection, flags or the per-host env file.
- Real scan output kept for debugging belongs under `/var/opt/netrecon` on the host, or in the gitignored `local/` directory, never in a tracked file.

If you are handed real output to work from (for example to write a parser), replace every identifying value before it goes anywhere near a tracked file.

## Commands

CI (`.github/workflows/ci.yml`) runs the `justfile`'s recipes.
`just ci` runs everything CI runs, and `just --list` shows the individual recipes.
When you change the CI workflow's steps, change the `ci` recipe to match.

- `just sync` installs the dependencies, including the dev group.
- The dev group includes repoutils, which runs the whitespace and sentence checks and makes `just lint` fail on Ruff warnings.
- `just check` runs every check without fixing anything.
  `just fix` applies the automatic fixes.
- `just test` runs the tests.
  `just coverage` runs them with a coverage report.
- `just run` runs the development server against a database in the repository root.
- `just docker-build` and `just docker-smoke` build the image and check it answers.
- `just compose-check` validates `compose/compose.yaml` with the values in `compose/example.env`.
- `just screenshots` saves light and dark screenshots of admin pages to the gitignored `screenshots/` directory.
  Install its Chromium first with `uv run --group screenshots playwright install chromium`.

### Screenshots

The screenshot tests in `screenshot_tests/` log in to a live server with Playwright's Chromium and capture each page in both colour schemes.
They sit outside `testpaths`, need the `screenshots` dependency group, and aren't measured for coverage.
Every page shows the same made-up network (`screenshot_tests/fake_network.py` and `fake_ai_usage.py`), with times relative to now, so a change shows up against realistic data.
The fake data follows the privacy rules above: documentation addresses, MACs from IANA's documentation block `00:00:5e:00:53:xx` or locally administered ones, and invented names.
When you add or change a page, add it to `test_page`'s list and extend the fake data so the page has something to show.
On a pull request, the `screenshots` job takes them and `post-screenshots` posts them as one PR comment, edited on each push.
Posting needs a `SCREENSHOTS_TOKEN` Actions secret: a fine-grained personal access token for this repository that can upload comment attachments, which `GITHUB_TOKEN` can't.
`just ci` leaves the screenshots out because they need Chromium.

### Repository checks

`just check-justfile` checks recipe names and dependencies against the repoutils standard.
The omissions in `pyproject.toml` explain which recipes do not apply here.
`just check-pins` checks tool versions and consistent action references.
`just duplicate-code-check` fails on copy-pasted blocks of more than 10 lines in `src` and `tests`, found with pylint.
Lower `min-similarity-lines` in `pyproject.toml` when a refactor allows it, and never raise it.
If removing a copy would make the code worse, wrap it in `# pylint: disable=duplicate-code` and `# pylint: enable=duplicate-code`.
`just check-agents-md` checks this file stays within the 32 KiB that Codex reads.
`just actions-lock-check` verifies the workflow lock and `just actions-lock` refreshes it.

Run `just exolot` to reproduce the advisory Exolot report for lines changed since the merge base with `origin/master`, or pass a base commit as in `just exolot BASE_SHA`.
CI runs exolot's own `analyze` action on the PR head instead of this recipe.
It reports findings in the whole repository, those on changed lines first, as annotations and in the job summary.
`just check-pins` keeps the action at the version `uv.lock` has, so bump both together.
For same-repository PRs outside Dependabot, CI also updates one findings comment in the PR conversation.
This PR-only report runs separately from `just ci` because the first run downloads the language server.
Findings never block merging, but analysis errors fail the job.
Fix findings when doing so improves the code and otherwise leave them visible without a `# NOSONAR` suppression.
Use the default rules, except those turned off in `pyproject.toml`'s `[tool.exolot.rules]` for repeated false positives, each with a concrete example beside it.

`just long-files` flags Python files over 500 lines outside migrations and allows 1,000 lines under `tests/` so related cases can share fixtures.
`just added-strings` reports new suppression comments relative to `origin/master` by default.
Check matches inside multiline strings manually because the report reads one added line at a time.
CI runs both in the `long-files` and `added-strings` jobs and posts each report as one PR comment, edited on each push.
Both reports are advisory and run separately from `just check`.

`just check` includes `just prose-check`, which fails when a file has too many long, clause-heavy or very short sentences.
Reword the sentences it lists and keep every condition and reason they give.

No bulk reformat was needed for these checks.
After a bulk reformat merges, add its commit's hash on `master` to `.git-blame-ignore-revs`, so `git blame` skips it.
Running any `just` recipe points Git's `blame.ignoreRevsFile` at that file, and `just blame-ignore-revs-check` checks it.

## Layout

- `src/netrecon/` is the Django project: `settings.py`, `urls.py`, the custom admin site (`admin_site.py`) and gunicorn's settings (`gunicorn_conf.py`: the access log).
- `src/netrecon/core/` holds shared pieces: the `/healthz/` view, the SQLite connection class (`database.py`, which creates the database file group-writable) and management commands: `ensure_superuser`, and `migrate_with_backup`, which the `migrate` service runs.
- `src/netrecon/inventory/` holds the data model (devices, interfaces, address sightings, facts, scan runs, events) and its admin, plus pure MAC and IP helpers in `addresses.py`.
- `src/netrecon/collector/` is the long-running collector (`manage.py collector`): `scheduler.py` runs jobs on their intervals, `runner.py` defines the jobs (one per source) and starts the scheduler, `lan.py` finds the LAN interface and the host's bridge gateway, `ingest.py` writes observations to the inventory, `health.py` holds the health checks (shown on the admin's Health page and printed by `manage.py healthcheck`, which `install.py --check` runs), `httpclient.py` bounds an HTTP exchange in time and size, `xmlfetch.py` fetches device descriptions with it and holds the hardened XML parser, `probing.py` holds what sources that query devices share (time budgets, target selection, TCP I/O and reading saved replies), `correlate.py` ties replies to MACs, `scans.py` records the run of a source with a list of targets, `multicast.py` sends the SSDP and WS-Discovery multicast queries and collects the replies, `packets.py` holds the stateless packet parsers for passive discovery, `sshkey.py` holds netrecon's SSH client key (for the ActivityWatch and AI usage sources), `adb_server.py` runs netrecon's own adb server and holds its adb key, and `sources/` holds one module per discovery source, plus `adb_pair.py`, which carries out the Android page's requests.
- `install/install.py` and `install/upgrade.py` are the host installer and `netrecon-upgrade` command: standard library only, run by the host's own Python (3.12 or later), and tested in `tests/install/` without Django.
  `install/aw_setup.py` is the same kind of script, run on a desktop to set it up for the ActivityWatch source.
  `install/ai_usage_setup.py` sets a machine up for the AI usage source, installing `install/ai_usage.py` as the forced command netrecon's key runs there.
- `src/netrecon/cloudflare/` is `netrecon-cf`, a workstation command for the Cloudflare configuration netrecon runs behind (#192): `api.py` is the REST client, `credentials.py` finds the token (`CLOUDFLARE_API_TOKEN` or `cf`'s stored OAuth token), `dump.py` fetches and normalizes, `check.py` validates the normalized dump against what netrecon needs, and `apply.py` plans and makes the writes that make the check pass.
  It doesn't use Django, so the Health page's drift check (#196) can reuse it.
- `tests/fixtures/` holds synthetic tool output for the parser tests.
  `tests/collector/fakes.py` holds the fake sockets and local servers the source tests share.
- `screenshot_tests/` holds the screenshot tests and their made-up network.
  They write to `screenshots/`.
- `compose/` holds the static Compose file and an example of the per-host env file.
- `docs/spike.md` records how Docker behaved on a real host (the Phase 0 spike).
- `docs/checklist.md` is the manual checklist to run on the real host after each phase.
- `PLAN.md` is the design.
  The GitHub issues track the work and are labelled by phase.

## Conventions

- Python 3.14, formatted and linted with ruff, type-checked with strict mypy (with django-stubs).
- Methods that override a base class method are marked with `@override`.
- Imports are absolute (`from netrecon.core import health`), never relative.
- Each discovery source keeps three layers apart: running the tool or socket I/O, parsing (a pure function from text or packets to dataclasses, unit-tested against synthetic fixtures), and ingesting into the database.
- Settings come from `NETRECON_*` environment variables, read in `settings.py`.
- Times are stored in UTC.
- Tests warn-as-error (`filterwarnings = ["error"]`), so fix a warning rather than suppressing it.

See [repository maintenance](docs/maintenance.md) for scheduled updates, Dependabot corrections and merges, and workflow permissions.
