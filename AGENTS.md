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
- `just docker-build` and `just docker-smoke` build the image and check its health endpoint and the login page's hashed stylesheet, including immutable caching.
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

### Exolot findings

CI's `exolot` job runs [exolot](https://github.com/skissane/exolot) (SonarQube for IDE's analysers) on the code.
It covers the whole repository, on pushes to `master` as well as on PRs, and shows the findings as annotations and in the job summary.
On PRs from this repository other than Dependabot's, `post-exolot` also posts them as a comment, with the ones on changed lines first, and hides the previous run's.
Findings never fail the job, but a failed analysis does.
The job uses exolot's own `analyze` action, which `just check-pins` keeps at the version `uv.lock` has, so bump both together.

Run the same analysis with `just exolot --exit-zero`, as extra arguments go to exolot.
Add `--diff-base origin/master --changed-only` to see only the findings on lines you changed.
It downloads the language server, about 250 MB, on the first run, so `just ci` leaves it out.
`just exolot-post <PR> exolot.md` posts a report made with `--format github-comment` from your machine.

- For each finding your PR adds, sketch the change that would fix it.
  Then fix it if the code would be better with that change, and leave it be if worse.
  Judge the fix on its merits, not on an earlier decision to leave a similar finding.
  Look for the fix that works, not just the one Sonar names.
- For a cognitive complexity finding (`python:S3776`), the threshold only decides which functions get looked at.
  Refactor only if the refactored code would read better than the current code.
  How far the score is over the threshold isn't a reason either way.
  Don't leave a function because it's only just over, or refactor one only because it's far over.
  Refactoring helps when it pulls out a step with its own name and purpose, or removes redundant state or repetition.
  Such steps include a view's planning apart from applying it, a formatting step inside a loop, or a parser's line cursor apart from its grammar.
  A group of guard clauses that together answer one question is another.
  It hurts when the pieces only make sense together, such as a polling loop's give-up checks that share its state.
  A reader would then jump between functions to follow one idea.
  When you recommend leaving one, say which of these applies, not how close to the threshold it is.
- Pay most attention to findings on lines your PR changes.
  Don't widen a PR to fix findings elsewhere unless asked.
- A finding you've chosen to ignore doesn't block a PR, and needs no reply or explanation.
- Don't suppress a single finding with a `NOSONAR` or `noqa` comment.
- `pyproject.toml`'s `[tool.exolot.rules]` turns off rules or changes their parameters project-wide, each with a comment giving a concrete example.
  Add one only for a rule whose findings in this repo are consistently noise, not to clear one finding.
  Cognitive complexity (`python:S3776`) has a threshold of 20 rather than Sonar's 15, as most functions scoring 16 to 20 here read better left alone.
  The threshold only picks which functions to look at, so don't raise it to hide ones that merely score low.

## Layout

- `src/netrecon/` is the Django project: `settings.py`, `urls.py`, the custom admin site (`admin_site.py`) and gunicorn's settings (`gunicorn_conf.py`: the access log).
- `src/netrecon/core/` holds shared pieces: the `/healthz/` view, the SQLite connection class (`database.py`, which creates the database file group-writable) and management commands: `ensure_superuser`, and `migrate_with_backup`, which the `migrate` service runs.
  `deploy.py` and `deploy_views.py` are the endpoints CI deploys through with a Cloudflare service token (#283).
  `cloudflare_views.py` is the Cloudflare page, which shows the live `netrecon-cf check` and shows and downloads the live `netrecon-cf dump`.
- `src/netrecon/api/` is not an app: it holds the REST API's `NinjaAPI` (`main.py`), page shape (`pagination.py`) and model registry (`registry.py`).
  Each app's endpoints and handwritten schemas are in its own `api.py`, except that `inventory/api_records.py` holds inventory's models other than devices.
  Authentication is in `core/api_tokens.py`, with the signing key in `core/jwt_auth.py`.
  A new model or field needs an entry in the registry, exposed or excluded with a reason, or `tests/api/test_registry.py` fails.
  It follows [taxtracker's API](https://github.com/skissane/taxtracker/blob/HEAD/docs/development/rest-api.md), so keep tokens, paging and the registry alike in both.
- `src/netrecon/inventory/` holds the data model (devices, interfaces, address sightings, facts, scan runs, events) and its admin, plus pure MAC and IP helpers in `addresses.py`.
  `identity.py` reads identity evidence (hostnames, SSH host keys) from facts for merge suggestions and shared MACs.
  A shared MAC (#315) has one interface row per device it's been seen with: `shared.py` attributes its sessions at ingest, `shared_repair.py` splits its past when it's marked, and `shared_hints.py` spots likely ones.
  Look an interface up by MAC with `shared.interfaces_by_mac`, which returns a shared MAC's current appearance.
- `src/netrecon/collector/` is the long-running collector (`manage.py collector`): `scheduler.py` runs jobs on their intervals, `runner.py` defines the jobs (one per source) and starts the scheduler, `lan.py` finds the LAN interface and the host's bridge gateway, `ingest.py` writes observations to the inventory, `health.py` holds the health checks (shown on the admin's Health page and printed by `manage.py healthcheck`, which `install.py --check` runs), `httpclient.py` bounds an HTTP exchange in time and size, `xmlfetch.py` fetches device descriptions with it and holds the hardened XML parser, `probing.py` holds what sources that query devices share (time budgets, target selection, TCP I/O and reading saved replies), `correlate.py` ties replies to MACs, `scans.py` records the run of a source with a list of targets, `multicast.py` sends the SSDP and WS-Discovery multicast queries and collects the replies, `dns.py` reads and writes DNS messages (for reverse DNS, mDNS and NetBIOS), `packets.py` holds the stateless packet parsers for passive discovery, `sshkey.py` holds netrecon's SSH client key (for the ActivityWatch and AI usage sources), `adb_server.py` runs netrecon's own adb server and holds its adb key, and `sources/` holds one module per discovery source, plus `adb_pair.py`, which carries out the Android page's requests.
- `install/install.py` and `install/upgrade.py` are the host installer and `netrecon-upgrade` command: standard library only, run by the host's own Python (3.12 or later), and tested in `tests/install/` without Django.
  The image carries `install/` and `compose/compose.yaml`, which install.py copies out to `/opt/netrecon/releases/<commit>` and runs from there (#299), so the host never runs a checkout's scripts.
  `tests/fixtures/upgrade_before_releases.py.txt` is upgrade.py as it was before releases, which the test of the switch from a checkout runs.
  `install/aw_setup.py` is the same kind of script, run on a desktop to set it up for the ActivityWatch source.
  `install/aw_deploy.py` does that from netrecon's host: it runs `aw_setup.py` on the desktop over SSH and saves the target with `manage.py activitywatch_target`.
  `install/ai_usage_setup.py` sets a machine up for the AI usage source, installing `install/ai_usage.py` as the forced command netrecon's key runs there.
  `install/ci_deploy.py` is the same kind of script, run by CI's `deploy` job.
- `src/netrecon/cloudflare/` is `netrecon-cf`, a workstation command for the Cloudflare configuration netrecon runs behind (#192): `api.py` is the REST client, `credentials.py` finds the token (`CLOUDFLARE_API_TOKEN` or `cf`'s stored OAuth token), `dump.py` fetches and normalizes, `check.py` validates the normalized dump against what netrecon needs, `apply.py` plans and makes the writes that make the check pass, `deploy.py` checks the deploy application (#283), `rest_api.py` checks the REST API's application (#303), `token_paths.py` holds what it shares with published apps' service token paths (#296), `service_tokens.py` holds the service token checks the deploy application shares with published apps (#285), `app_tokens.py` creates, refreshes and rotates published apps' tokens, `app_auds.py` saves published apps' AUDs in netrecon, `host.py` runs `manage.py` on netrecon's host, `health_token.py` creates the Health page's read-only API token (#289), and `published.py` validates the list that `manage.py export_published_apps` writes on netrecon's host (#279).
  It doesn't use Django, so the Health page's drift check (#196) can reuse it.
- `src/netrecon/snmp/` is `netrecon-snmp`, a workstation command with subcommands (`cli.py`).
  `setup.py` sets up snmpd with a read-only SNMPv3 user on a macOS or Ubuntu machine over SSH, `check.py` checks the user can authenticate to an agent, and `dump.py` walks an agent and prints what it exposes.
`saved.py` fetches the credentials saved in the admin (`inventory.SnmpCredentials`, printed by `manage.py snmp_credentials`) through `cloudflare/host.py`, when the command line leaves them out.
  `oids.tsv` is the OID table `dump` names variables with, generated by `mibtree.py` (`just snmp-oids`) from net-snmp's MIBs, so regenerate it rather than edit it.
  `oids.py` reads it and formats values, and `columns.py` groups variables into scalars and columns, inferring the ones the table doesn't know.
  The SNMPv3 client is netrecon's own, without Django: `ber.py` is BER encoding, `usm.py` is USM's keys, HMAC-SHA-96 and AES-128, `message.py` reads and writes messages and PDUs, and `client.py` does engine discovery, authPriv requests and walks over UDP.
  `tests/snmp/agent.py` is a fake agent for its tests.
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
