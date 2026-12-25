# Architecture

`kerbside-client` is the command line and REST client for
[Kerbside](https://github.com/shakenfist/kerbside), a SPICE VDI proxy.
It talks to a Kerbside API server over HTTP and, for the console
commands, hands the `.vv` file the server returns to a local SPICE
viewer. It holds no state of its own: there is no database, no cache on
disk and no daemon.

## Component inventory

| Component | File | Responsibility |
|-----------|------|----------------|
| CLI | `kerbside_client/main.py` | The `kerbside-client` entry point: a click command group per noun (`source`, `console`, `session`), output formatting, and launching the viewer |
| API client | `kerbside_client/apiclient.py` | `Client`, the HTTP layer: capability probe, authentication, request/response logging, and turning every failure -- a status code, a transport error, an unreadable body -- into one of its own exceptions |
| Unit tests | `kerbside_client/tests/unit/` | stestr suite over both modules, run by `tox -epy3`; see [docs/testing.md](docs/testing.md) |

Two files, 650 lines. Anything that is not output formatting or a
click decorator belongs in `apiclient.py`, so that a caller embedding
the client in their own program gets it without importing the CLI.

## How a command reaches the server

1. The `cli` group records the URL from `--apiurl` or
   `KERBSIDE_API_URL` on the click context. It does not build a client
   there: `main._client(ctx)` does that the first time a command asks
   for one, and caches it on the same context, so a command that needs
   nothing from the server -- `version` -- reaches no server.
2. `Client.__init__` immediately `GET`s the base URL and records
   `capabilities` from the JSON it returns. `check_capability()` reads
   that list, so a command can refuse before making a request the
   server cannot serve. This probe goes through the same
   `_actual_request_url()` as every other request, so it maps status
   codes like the rest: it is the first request any command makes, and
   a deployment that is down fails here rather than anywhere more
   informative. The base URL must therefore answer `200` with a JSON
   object. That was already the requirement -- step 3 probes the same
   URL through the same mapping before authenticating, so a root that
   answers `404` has never got as far as a command -- but it is now
   refused at construction rather than on the first request.
3. On the first authenticated request, the client probes the base URL
   with redirects disabled. A `301` means the deployment has moved, and
   `base_url` is rewritten to the `Location` for the rest of the
   process.
4. It then `POST`s `OS_USERNAME` and `OS_PASSWORD` -- read from the
   environment, not from any flag or config file -- to `/auth`, and
   caches `Bearer <access_token>` in memory for the life of the
   process. A later `401` re-authenticates once and retries the
   request; a second failure propagates. A token supplied with
   `--token` or `KERBSIDE_TOKEN` replaces the login, but not the probe
   in step 3: it is cached the same way, and a `401` on it propagates
   at once, because there is nothing to renew it from. See
   [docs/authentication.md](docs/authentication.md).
5. Responses are mapped to exceptions by status code, and the CLI group
   turns each into a one-line message and a non-zero exit:

   | Status | Exception |
   |--------|-----------|
   | 400 | `RequestMalformedException` |
   | 401 | `UnauthenticatedException` |
   | 403 | `UnauthorizedException` |
   | 404 | `ResourceNotFoundException` |
   | 500 | `InternalServerError` |
   | any other non-200 | `APIException` |

   A failure that produces no status code at all gets an exception too,
   because the client's contract is that an expected failure is an
   exception of ours and not the HTTP library's:

   | Failure | Exception |
   |---------|-----------|
   | No server configured | `UnconfiguredException` |
   | Connection refused, DNS failure, TLS failure, timeout | `APIUnreachableException` |
   | A body that is not JSON, or an authentication with no token | `InvalidException` |
   | A root document or authentication response which is JSON but not an object | `InvalidException` |

   `APIUnreachableException` subclasses `APIException` so that a caller
   catching that catches every failure of a request; it carries the
   transport error in `text` and `None` as its status code.
   `InvalidException` does not, because there is no status code to
   report. Every endpoint that decodes JSON goes through
   `Client._request_json()`, which is what guarantees none of them
   reaches `json.loads()` unguarded. The shape of a decoded body is
   not checked there, because `/source` and `/console` legitimately
   answer with a JSON array and `/session` with an object keyed by
   session id; the two places that index into a body -- the capability
   probe and `/auth` -- check it themselves.

   A traceback from the CLI therefore means a defect in the client
   itself. `GroupCatchExceptions` deliberately does not catch
   `Exception`, and two tests in `test_main.py` hold that line -- see
   [docs/testing.md](docs/testing.md).

Every endpoint is a `GET` except three. `/auth` is a `POST` because it
carries credentials, and the two terminate routes --
`/console/<source>/<uuid>/terminate` and `/session/<id>/terminate` --
are `POST` because Kerbside will not accept them any other way: it
moved both off `GET` so that flask-jwt-extended's cookie CSRF check
would cover them, and answers a `GET` with `405`. This client
authenticates with a bearer token rather than a cookie, so the
double-submit check that change was made for does not apply to it, and
neither route needs a CSRF token or a body.

Every request carries a `User-Agent` built from the package version, so
a server's logs identify which client version spoke to it.

## Connecting to a console

`console direct` and `console proxy` differ only in which endpoint
produces the `.vv` file: `direct` returns connection details for the
hypervisor itself, `proxy` returns details for the Kerbside proxy.
Both then go through `_vv_helper()`, which writes the file -- to
`--output`, or to a temporary file it deletes afterwards -- and runs
`--execute` (`remote-viewer` by default) against it with
`shell=True`. The file carries a single use console token, so a
regular file is created and chmodded `0600` on the descriptor; the mode
is not forced on a device or pipe, which `--output` can also name. `--execute none` writes the file and launches nothing.

This is the only place the client runs another program, and it is why
`--output` and `--execute` are worth reading carefully before being
changed.

## Output formats

Three mutually exclusive flags on the top-level group, carried in the
click context rather than passed down: `--pretty` (default, a
`PrettyTable`), `--simple` (comma separated, for scripts) and
`--json` (the server's JSON, re-indented). Every listing and show
command implements all three, and a new one is expected to.

`--simple` is for scripts but is not a typed format: a column the
server could not fill reads `-`, not an empty field. `session list`
does that for either half of a row -- the three columns taken from one
of a session's channels when it has none, and the three naming its
console when the server no longer knows which console that is -- so a
consumer parsing `created` as an epoch has to tolerate it. The session
id is never unfilled: it comes from the earliest channel, or from the
listing's key when the session has none.

Both halves are states a live Kerbside reaches rather than defensive
padding. A session is torn down between the server building its
response and the client printing it; and the server builds a session
from the console token which minted it, so terminating a session
removes that token while the proxy is still tearing the relay down.
Either way the listing reports what is known and marks the rest,
because one such session used to take the whole listing down with it.

## Supported platforms

The client must install and run on the system Python provided by each
distribution Shaken Fist builds images for
(<https://images.shakenfist.com/README>). The oldest Python in this
table determines the `requires-python` floor in `pyproject.toml` and
the `constraints.python` value in `renovate.json`.

| Distribution | Python version |
|--------------|----------------|
| Ubuntu 20.04 | 3.8 |
| Ubuntu 22.04 | 3.10 |
| Ubuntu 24.04 | 3.12 |
| Debian 11 | 3.9 |
| Debian 12 | 3.11 |
| Debian 13 | 3.13 |
| CentOS 9-stream | 3.9 |
| Fedora 41-43 | 3.13 |

**Current minimum: Python 3.8** (Ubuntu 20.04).

When a distribution leaves this table, `requires-python` and
`constraints.python` both move with it. The `python-version` audit
checks the two agree; it cannot check that the floor is the right one,
which is what this table is for.

## Packaging and distribution

`pyproject.toml` with `setuptools_scm`: the version comes from the most
recent `v*` tag and is written to `kerbside_client/_version.py` at build
time. A build with no `v*` tag reachable produces a `0.1.devN`
version, and `get_user_agent()` reports "unreleased development
version" when run from a checkout that was never built.

`setuptools_scm` also offers every git-tracked file to the sdist, so
`MANIFEST.in` prunes `docs/plans/`: the plans are working history,
kept in git, and nobody installing a release needs them. The wheel
carries only the import package, and `pyproject.toml` keeps the tests
out of it.

Releases use the fleet's release automation, copied from
`templates/release-automation/` in shakenfist/development. Pushing a
`v*` tag runs `release.yml`: a gate that fails unless `ci.yml`
succeeded on the tagged commit, a build checked by `twine` and
`check-dist`, then -- after a reviewer approves the `release`
environment -- a Sigstore-signed tag, a PyPI upload through a trusted
publisher, and a GitHub release. `RELEASE-SETUP.md` is the one-time
GitHub and PyPI configuration this needs. A released version installs
from PyPI as `kerbside-client`; a git checkout is how to install work
that has not been released, which until the first `v*` tag is
everything.

The gate is why merges go through a merge queue on `develop`: the
queue's `merge_group` run tests each commit as it will land, and that
run is the one the gate counts. `docs/releasing.md` has the procedure
and the recovery for each failed job.

## Continuous integration

| Workflow | Trigger | What it does |
|----------|---------|--------------|
| `ci.yml` | pull request, merge group, push to `develop`, dispatch | pre-commit hooks, flake8 over changed files, the unit tests, then the shared automatic reviewer; "Can enqueue" and "Can merge" for the merge queue |
| `release.yml` | `v*` tag, dispatch | CI gate, build, signed tag, PyPI and GitHub release (a dispatch only builds) |
| `secret-scan.yml` | pull request, push to `develop` | gitleaks over all history reachable from `HEAD`, with a positive control |
| `codeql-analysis.yml` | pull request, push, weekly | CodeQL, skipped for review-only and docs-only changes and for forks |
| `pr-re-review.yml` | issue comment | re-runs the automatic review on request |
| `pr-retest.yml` | issue comment | dispatches the workflow named by `RETEST_WORKFLOW` |
| `export-repo-config.yml` | daily | writes GitHub settings into the tree as a pull request |
| `prune-reviews.yml` | push, schedule | maintains the human review marks |

Everything but two jobs runs on the `static` runner pool, because
nothing else changes the machine. The two take a throwaway `vm` runner:
gitleaks, which is only packaged from Debian 13 onward, and the
release's `sign-tag`, which installs gitsign with `sudo` and writes
global git config.

Renovate does not run from a workflow in this repository. It runs
centrally, from `shakenfist/development`'s fleet runner, over every
repository in the organisation, and `renovate.json` extends that
repository's `renovate-fleet` preset, which holds the shared policy: the
schedule, the 3-day `minimumReleaseAge`, automerge off, the pre-commit
manager and SHA pins for third-party actions. [The Renovate
audit](https://github.com/shakenfist/development/blob/main/docs/audits/renovate.md)
describes the runner, its cadence and the preset. What stays in this
repository's `renovate.json` is specific to it: the Python version
constraint. Do not add a per-repository Renovate workflow back: two
Renovate instances over one repository race on branch creation.

## Documentation

`docs/` holds the deep dives, and this section is the index of them.

* [docs/authentication.md](docs/authentication.md): the server URL and
  the two ways to authenticate, a username and password or a bearer
  token the caller already holds, and when to use which.
* [docs/testing.md](docs/testing.md): how the unit tests are
  structured, what they mock, how a known defect is marked so that
  fixing it cannot silently leave the marker behind, and how CI treats
  a pull request from a fork.
* [docs/releasing.md](docs/releasing.md): how a change merges, how to
  cut a release, and how to recover from one that fails.

`docs/plans/` also exists, but holds working history rather than deep
dives, and is pruned from the sdist (see Packaging and distribution).
`AGENTS.md` carries the convention for where a new page goes.

## Human review tracking

This repository carries the fleet's whole-file review tracking:
`REVIEWS.md` records which files have been reviewed at their current
content, `.vscode/*.weaudit*` holds the weAudit state behind it, and
`.vscode/review-scope.toml` decides which files are subject to review
at all. All of it is generated -- see
[the fleet documentation](https://github.com/shakenfist/development/blob/main/docs/code-review-tracking.md)
for how the attestations work and how to verify them.
