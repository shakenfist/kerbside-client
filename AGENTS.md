# Working in this repository

`kerbside-client` is the client for the Kerbside SPICE VDI proxy.
`ARCHITECTURE.md` describes what the two modules do and how a command
reaches the server; this file is the conventions and the traps, which
reading the code will not tell you.

## Code style

* Single quotes for every string except docstrings, which use double
  quotes. Never triple single quotes.
* Wrap at 120 characters. `flake8 --max-line-length=120` is the
  arbiter, and it is the only linter run over the Python.
* `%` formatting, not f-strings or `.format()`. The whole tree uses it
  and consistency is worth more here than the newer syntax; it is also
  what the Python 3.8 floor was written against.
* No trailing whitespace.

The tree is flake8 clean as of November 2026, which it had not been
before. Keep it that way: `tools/flake8wrap.sh` lints only the files a
change touched, so a violation introduced now fails CI on the change
that introduces it rather than sitting in the backlog.

## Before you commit

```bash
pre-commit run --all-files     # actionlint, shellcheck, skillsaw,
                               # source size ratchet
tox -eflake8                   # flake8 over the files HEAD touched
tox -epy3                      # the unit tests
```

All three run in CI. `tox -eflake8` diffs against `HEAD~1`, so it
reports nothing until the change is committed -- run it after
committing, and amend if it complains.

The source size ratchet fails when a source file crosses 1,500 lines,
or grows past the length recorded for it in
`tools/source-size-baseline`. Nothing here is over the threshold yet,
so that file holds only its header. Taking a file over the line means
adding its entry by hand and saying in the pull request why it should
grow rather than split -- that one-line diff is the whole mechanism.
Shrinking needs nothing; `tools/source-size-ratchet.py --update`
tightens the baseline when you want it tightened. Never edit
`tools/source-size-ratchet.py` itself: it is a byte-for-byte copy of
`templates/source-size-ratchet/` in shakenfist/development, changed
there and re-synced, so that one review of the template is a review of
every copy.

## Unit tests

They live in `kerbside_client/tests/unit/`, run under stestr via
`tox -epy3`, and cover both modules. `docs/testing.md` is the guide;
three things in it will bite before you have read it.

* Inherit from `base.ApiClientStateTestCase` or
  `base.MainStateTestCase`, not from `testtools.TestCase`. Both
  modules keep state in globals -- `apiclient.LOG`,
  `apiclient.VERSION_CACHE`, `main.CLIENT` -- and those base classes
  put it back.
* Invoke a command object directly with an `obj=` context rather than
  going through the `cli` group, which builds a real API client and
  probes the server before it dispatches.
* Four tests are `expectFailure` over known defects, and testtools
  fails the run when one starts passing. Fixing a defect therefore
  means deleting its `expectFailure` in the same change.

Mock the boundary -- `requests.request` for the API client,
`apiclient.Client` for the CLI -- and never the code under test.

## Version handling

The version is derived from git tags by `setuptools_scm` and written to
`kerbside_client/_version.py` at build time. Three consequences:

* Never commit `_version.py`. It is gitignored, and a tracked copy
  shadows the build-time value and ships a stale version.
* `get_user_agent()` imports it and falls back to "unreleased
  development version". Do not reintroduce `pbr`, which this used to
  read the version through; it left with `setup.py`.
* A pushed `v*` tag is a release: `release.yml` builds, signs and
  publishes it to PyPI once a reviewer approves the `release`
  environment. There are no tags yet. Do not push one until every step
  of `RELEASE-SETUP.md` is done -- a release that fails at
  `publish-pypi` has already force-pushed a signed tag, and the only
  recovery is to burn that version.

## Repository settings that the files depend on

These live in GitHub rather than in the tree, and a change to the
tree cannot fix any of them:

* `RETEST_WORKFLOW` must be the repository variable `ci.yml`.
  `pr-retest.yml` is copied verbatim from the fleet template and
  dispatches whatever that variable names, defaulting to
  `functional-tests.yml`, which does not exist here.
* Fork pull requests must stay behind "require approval for all
  external contributors" in Settings > Actions. `ci.yml` runs
  pull-request-controlled code on the shared, persistent `static`
  runner pool, and that setting is the only thing in front of it. If it
  is ever relaxed, those jobs move to the throwaway `vm` pool.
* The release path in `RELEASE-SETUP.md`: the PyPI trusted publisher,
  the `release` environment, the `v*` tag ruleset, and the merge queue
  on `develop` requiring "Can enqueue" and "Can merge". The queue must
  stay serial (`max_entries_to_build: 1`), because `ci.yml`'s
  merge-group concurrency key cancels any other queue run as
  superseded.

## Keep these two numbers in step

`requires-python` in `pyproject.toml` and `constraints.python` in
`renovate.json` state the same fact, and the `python-version` audit
fails if they disagree. Both come from the supported platform table in
`ARCHITECTURE.md`; change the table first.

## Generated files not to edit by hand

* `REVIEWS.md` and `.vscode/*.weaudit*` -- the human review marks,
  maintained by `tools/review-tracking.sh` and `prune-reviews.yml`.
* `.github/exported-config/` -- written by the daily
  `export-repo-config.yml` run from the live GitHub settings. Changing
  a setting means changing it in GitHub and letting the export follow.
* `.vscode/review-scope.toml` is the exception: it is hand-written
  policy deciding which files get reviewed, and a change to it needs
  the same review as a change to code.

## Known defects

None is fixed, and each has an issue and a test marked `expectFailure`
that will start failing the moment it is -- see the table in
`docs/testing.md`.

* [#17](https://github.com/shakenfist/kerbside-client/issues/17):
  `_vv_helper()` refers to `temp_name` in the branch where the caller
  passed `--output`, where that name was never bound, so
  `console direct -o file.vv` raises `NameError` instead of launching
  the viewer.
* [#18](https://github.com/shakenfist/kerbside-client/issues/18):
  `kerbside-client version` cannot run without a server. The `cli`
  group constructs the API client -- which probes the server for its
  capabilities -- before any subcommand, so printing the client's own
  version requires a reachable Kerbside API.
* [#30](https://github.com/shakenfist/kerbside-client/issues/30):
  `session show` does not work in any output format but `--json`.
  `get_sessions()` returns a dict keyed by session id, and
  `show_session()` iterates that value rather than its `channels`
  list, so it walks the key strings and raises `TypeError` on the
  first subscript.
* [#31](https://github.com/shakenfist/kerbside-client/issues/31):
  `session list` raises `UnboundLocalError` on a session with no
  channels: the loop variable is read after the loop, and an empty
  list never binds it. One such session hides the whole listing.

## Documentation

`docs/` holds the deep dives -- [docs/testing.md](docs/testing.md) so
far. `README.md` is a pitch and points at the Kerbside repository for
everything about the server. New documentation goes in `docs/`, with a
summary and a link left behind here, not another section in this file,
which is loaded into every session.
