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
or grows more than 5% past the length recorded for it in
`tools/source-size-baseline`. An entry there is a floor with that much
headroom above it rather than a measurement, so two pull requests that
both grow one file do not conflict over its line; the comment ratchet
below takes no headroom. Nothing here is over the threshold yet, so
that file holds only its header. Taking a file over the line means
adding its entry by hand and saying in the pull request why it should
grow rather than split -- that one-line diff is the whole mechanism.
Shrinking needs nothing; `tools/source-size-ratchet.py --update`
tightens the baseline when you want it tightened. The same tool has a
second, comment-block ratchet: `tools/comment-block-baseline` lists every
file with a comment block over 15 lines, and lengthening one or adding a
new one fails the hook until its entry is raised by hand, with the reason
in the pull request. `--report` lists the blocks, and `--update` tightens
entries after you trim one. Never edit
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
* Invoke a command object directly with an `obj=` context holding a
  fake client. `main._client()` reads the client off that context, so
  nothing reaches the network.
* Mark a known defect with a test asserting what the command *should*
  do plus `self.expectFailure()`, and testtools will fail the run when
  it starts passing -- so the fix has to delete the marker in the same
  change. There are none right now.

Mock the boundary -- `requests.request` for the API client,
`apiclient.Client` for the CLI -- and never the code under test.

## The API client is built on first use, not up front

`main._client(ctx)` constructs `apiclient.Client` the first time a
command asks for it and caches it on the click context. The `cli`
group callback deliberately does not build one: it runs before click
dispatches, and constructing a client probes the server, so building
it there made every command need a reachable Kerbside -- including
`version`, which asks the client nothing. A new command reads the
client with `_client(ctx)` and never `ctx.obj['CLIENT']`.

## Every expected failure is one of our exceptions

A traceback out of `kerbside-client` means a defect in
`kerbside-client`. Two conventions keep it that way, and both are
enforced by tests that will tell you off by name:

* `apiclient` raises its own exception for everything -- a status code,
  a transport failure (`APIUnreachableException`), a body that will not
  parse (`InvalidException`). Never let a `requests` or `json`
  exception out of the module, and read a response body with
  `Client._request_json()` rather than calling `.json()` yourself.
* `main.GroupCatchExceptions` catches those by name and must not catch
  `Exception`. A new exception class needs a handler there; a
  `NameError` must still produce a traceback. See
  [docs/testing.md](docs/testing.md) for the two tests that hold both
  halves of this line.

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
  environment. Do not push one until every step of
  `RELEASE-SETUP.md` is done -- a release that fails at
  `publish-pypi` because the trusted publisher was never configured has
  already force-pushed a signed tag, and the only recovery is to burn
  that version. `docs/releasing.md` covers every other failure.

## Repository settings that the files depend on

These live in GitHub rather than in the tree, and a change to the
tree cannot fix any of them:

* `RETEST_WORKFLOW` must be the repository variable `ci.yml`.
  `pr-retest.yml` (like everything in `SECURITY.md` outside its
  per-repository markers) is copied verbatim from the fleet template and
  dispatches whatever that variable names, defaulting to
  `functional-tests.yml`, which does not exist here.
* Fork pull requests must stay behind "require approval for all
  external contributors" in Settings > Actions. `ci.yml` runs
  pull-request-controlled code on the shared, persistent `static`
  runner pool, and that setting is the only thing in front of it. If it
  is ever relaxed, those jobs move to the throwaway `vm` pool, and
  `.github/fork-posture.json` and
  [docs/testing.md](docs/testing.md#fork-pull-requests) change too. A
  new self-hosted job a fork can reach needs an entry in
  `.github/fork-exposure.json`.
* Private vulnerability reporting must stay enabled in Settings >
  Advanced Security: `SECURITY.md` sends every reporter to the advisory
  form, which does not exist without it. It is not in
  `repository-settings.json`.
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

## Where new documentation goes

In `docs/`, as a page of its own. `ARCHITECTURE.md` says what each
page covers and is the place to add the summary and link that point at
a new one; do not add another section to this file instead, because it
is loaded into every session and so costs context on every task
whether or not the task touches the subject.

Change this file only when a convention changes, and
`ARCHITECTURE.md` only when the shape of the system does or a page is
added to or removed from `docs/` -- that index is the one edit to it
that is not about system shape. `README.md` is a pitch: it links into
`docs/` and points at the Kerbside repository for everything about
the server.
