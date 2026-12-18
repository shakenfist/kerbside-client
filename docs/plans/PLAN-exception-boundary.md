# No expected failure reaches the user as a traceback (issue #45)

## Prompt

Before responding to questions or discussion points in this document,
read the code rather than the issue. The repository is two modules and
650 lines: `kerbside_client/apiclient.py` is the HTTP layer and
`kerbside_client/main.py` is the click CLI. Read both in full, plus
`kerbside_client/tests/unit/test_main.py`,
`kerbside_client/tests/unit/test_apiclient.py` and
`docs/testing.md`.

`AGENTS.md` holds the conventions this repository enforces -- single
quotes, `%` formatting, a 120 column wrap, the state-restoring test
base classes, and the rule that anything which is not output
formatting or a click decorator belongs in `apiclient.py` so an
embedder gets it without importing the CLI. That last rule decides
most of this plan. `ARCHITECTURE.md` has the status-code to exception
table that this change adds rows to.

Issue #45 was filed out of the review on #44 and proposes six lines.
The investigation below found it is right about what it names and
incomplete about the failure it argues from, so take the issue as
evidence rather than as the specification.

<!-- shared-block: plan-file-conventions v3 -->
Plan file conventions (shared block; do not edit -- the canonical
copy lives in shakenfist/development at
`templates/shared-blocks/plan-file-conventions.md`):

- All planning documents live in `docs/plans/`.
- A phase is planned in detail either in a file of its own or as a
  prose section of the master plan. Both are allowed, and a
  repository that prefers sections says so once, in a paragraph
  above the table in `docs/plans/index.md`, rather than in every
  plan. A phase file is named for its master plan, sits in the same
  directory as it, and appends `-phase-NN-descriptive` before the
  `.md` extension.
- Either way the master plan tracks every phase, in order, in one
  table under its Execution section. `Merged` is last, and the push
  audit is the last row, for the reasons given in
  `plan-push-audit-phase`
  (`templates/shared-blocks/plan-push-audit-phase.md` in
  shakenfist/development). The `Plan` column names the phase file,
  so it is present with phase files and absent with sections --
  there is no file to name:

  | Phase | Plan | Status | Merged |
  |-------|------|--------|--------|
  | 1. Schema migration | PLAN-thing-phase-01-schema.md | Not started | |
  | 2. Public API | PLAN-thing-phase-02-api.md | Not started | |
  | 3. Push audit | - | Not started | |

  Or, where the phases are sections and there is no file to name:

  | Phase | Status | Merged |
  |-------|--------|--------|
  | 1. Schema migration | Not started | |
  | 2. Public API | Not started | |
  | 3. Push audit | Not started | |

  A plan that tracks its phases in prose alone, with no table,
  records each landing as the `Merged:` line in that phase's own
  section, which is the form `plan-push-audit-phase` describes.
  Where `plan-phase-landing` says `Merged` cell, that line is the
  cell.

- One commit per logical change, and at minimum one commit per
  phase. Unrelated changes are not batched into a single commit.
  Each commit is self-contained: it builds, passes tests, and has
  a message explaining what changed and why.
<!-- shared-block-end -->

## Situation

`GroupCatchExceptions.__call__` (`main.py:29-53`) catches five
`APIException` subclasses by name and turns each into a `LOG.error()`
and `sys.exit(1)`. Everything else that can come out of a command
reaches the user as a traceback.

What was verified in the tree at `6b4d38c`:

| Failure | Raised at | Today |
| --- | --- | --- |
| No `--apiurl` and no `KERBSIDE_API_URL` | `apiclient.py:70-72`, `UnconfiguredException` | traceback |
| 400, 401, 403, 404, 500 | `apiclient.py:128-130` via `STATUS_CODES_TO_ERRORS` | message, exit 1 |
| Any other non-200 on a command's request | `apiclient.py:135-137`, bare `APIException` | traceback |
| Any non-200 on the **capability probe** | nowhere -- see below | traceback |
| Server down, DNS failure, refused connection, TLS failure | `requests` raises its own | traceback |
| A 200 whose body is not JSON | `json` raises its own | traceback |

The last three rows are the point of this plan, and the issue does not
mention them.

`Client.__init__` calls `_collect_capabilities()`
(`apiclient.py:77-84`), which does its own `requests.request()` and
then `r.json()` with **no status check at all**. So the case issue #45
argues from -- "a 502 or 503 from a proxy in front of the API" -- does
not in fact produce the bare `APIException` the issue proposes to
catch. The probe runs before any command's own request, and a proxy's
HTML error page makes `r.json()` raise `json.JSONDecodeError`. Adding
the two handlers the issue asks for would leave that exact scenario
printing a traceback.

Nothing anywhere catches a `requests` transport error, which is the
most common failure of all: a wrong hostname or a stopped Kerbside is
a `requests.exceptions.ConnectionError` traceback out of the capability
probe.

Two tests pin the known gap and say in comments that they document
rather than endorse it:
`GroupCatchExceptionsTestCase.test_an_unmapped_api_error_is_not_caught`
and `test_unconfigured_is_not_caught_either`
(`test_main.py:165-188`). `docs/testing.md:118-128` names the issue and
commits to flipping both when it is fixed.

One thing that makes this smaller than the issue claims: an uncaught
exception already exits 1, because that is what the interpreter does.
The `sys.exit(1)` in each handler is not a change in exit status for
any of these cases -- it is the same status with a line of text instead
of a traceback. A script branching on the exit code sees no change at
all. Only a script scraping stderr does, and a traceback is not an
interface anything should be scraping.

Two exception classes, `IncapableException` and `InvalidException`
(`apiclient.py:16-21`), are defined and raised nowhere in the tree.
`InvalidException` is the natural home for a response that is not JSON,
which is how this change retires one of them.

## Mission and problem statement

Every failure the client can reasonably expect -- misconfiguration, an
unreachable or unhealthy server, an unmapped status code, a response
that is not JSON -- exits 1 with one line naming the problem. A
traceback from `kerbside-client` means a defect in
`kerbside-client`, and not an ordinary bad day for the deployment it is
talking to.

Explicitly not in scope: a blanket `except Exception` in the group
callback. A `NameError` of the kind issue #17 was, or a `KeyError` on a
response field the server changed, must keep printing a traceback. The
boundary being drawn here is "the server or the invocation was wrong",
not "something went wrong".

## Open questions

These are the decisions the plan wants settled before step 1, and the
reason this is a plan rather than a patch. Each has a recommendation;
disagreeing with one changes only the step it names.

**Settled on 2026-12-06**: Michael accepted all five recommendations as
written, so the steps below were implemented against them. Where the
implementation went beyond the letter of a recommendation it says so in
the commit which did it -- there are two such places, the access token
check in step 1 and the rewording of the `InvalidException` messages in
step 2.

### 1. Where do transport errors become our exception?

`requests.exceptions.RequestException` could be caught in
`GroupCatchExceptions`, which is three lines and touches one file.

**Recommendation: wrap it in `apiclient.py` instead**, as a new
`APIUnreachableException(APIException)` raised from the two places
`requests.request()` is called (`_actual_request_url`,
`_authenticate`). `AGENTS.md` is explicit that the HTTP layer's
contract belongs to the HTTP layer so that an embedder gets it without
importing the CLI, and a caller using `Client` directly today has to
know to catch both our exceptions and `requests`'. Catching
`requests` in `main.py` would fix the CLI and leave every other
consumer where it was -- the receiver-side fix, not the caller-side
one.

The cost is one more class and a `from e` chain to keep the original
traceback for `--verbose`. The subclass choice means `status_code` is
`None` for it, which the bare `APIException` message format has to
tolerate.

### 2. Does the capability probe get its own handling, or reuse the request path?

`_collect_capabilities()` duplicates `requests.request()` and skips the
status mapping.

**Recommendation: make it call `self._actual_request_url('GET', '')`**
and read `.json()` off the result. That method already prepends
`base_url`, sets the `Accept` and `User-Agent` headers, logs the
request and response, and maps the status, so the probe inherits all of
it and the duplication goes. `Authorization` is `None` at that point
and `requests` omits a `None` valued header, so the request on the wire
is the same one as today.

This is the fix that actually closes the 502-from-a-proxy case the
issue is about.

### 3. What happens to a 200 whose body is not JSON?

**Recommendation: `InvalidException`**, raised from one helper that
every `.json()` call site goes through, with a message naming the URL
and the first of the body. This is a real deployment failure -- a login
portal or a proxy error page served with a 200 -- and it is the other
half of question 2.

Open sub-question worth a sentence in review: `InvalidException` is not
an `APIException` subclass, so it needs its own handler in the group.
Making it one instead would give it `status_code` and `text` for free
and shrink the group by a handler. The plan assumes **not** -- a
response that parsed as nothing is not an API error with a status code,
and the existing class is deliberately a plain `Exception` -- but it is
a defensible change either way.

### 4. The exact message wording

The issue is right that this is a decision. Proposed, each prefixed by
nothing and logged through `LOG.error` like the five that exist:

| Exception | Message |
| --- | --- |
| `UnconfiguredException` | `Not configured: %s` (the exception's own text, which already reads "You have not specified the server to communicate with") |
| `APIUnreachableException` | `Cannot reach the API at %s: %s` (base URL, the `requests` exception's text) |
| `InvalidException` | `Invalid response from %s: %s` |
| bare `APIException` | `API error %s: %s` (status code, `e.text` **in full**) |

The last one answers the question the issue leaves open: print `e.text`
whole, as `InternalServerError` does, rather than through
`error_text()`. An unmapped status is by definition one we did not
expect, so the body is evidence rather than noise, and a proxy's error
page will not have an `error` key for `error_text()` to find anyway.
A `None` status code (question 1's cost, if `APIUnreachableException`
is reached by its parent handler rather than its own) must not render
as `API error None:`, which is why it gets its own handler above it.

### 5. Should `IncapableException` go?

It is dead and `check_capability()` returns a bool that no caller
turns into it.

**Recommendation: leave it alone and say so in the pull request.**
It is one unused class, removing it is a public API change for
embedders, and this change is already touching the exception taxonomy
enough to review. Worth an issue of its own if it is still dead in six
months.

Review round amendment: keeping it means it needs a handler like every
other class here. The first version of the forgotten-handler test
walked only the `APIException` subclasses, so it did not notice that a
public, plain-`Exception` class had none -- which is precisely the hole
the test exists to close. Step 4 widened the walk to every exception
class `apiclient` defines and gave `IncapableException` a handler.

## Execution

One commit per step. Steps 1 to 4 each stand alone: the tree builds and
the suite passes after each. Step 4 was added during review and is
described in the pull request's comment thread.

| Step | What | Files | Status | Merged |
| --- | --- | --- | --- | --- |
| 1 | Transport and non-JSON failures become our exceptions: `APIUnreachableException`, `InvalidException` raised from a shared JSON helper, probe reuses `_actual_request_url`. Tests for each, mocking `requests.request` only. | `apiclient.py`, `tests/unit/test_apiclient.py` | Complete | 0b2433b |
| 2 | The group catches `UnconfiguredException`, `APIUnreachableException`, `InvalidException` and bare `APIException`. Flip `test_an_unmapped_api_error_is_not_caught` and `test_unconfigured_is_not_caught_either` to assert the message and the exit code, renaming both. Add a test per new handler. | `main.py`, `tests/unit/test_main.py` | Complete | 0b2433b |
| 3 | Documentation: rewrite `docs/testing.md:118-128` so it no longer claims a known defect, extend the status-to-exception table and step 2 of "How a command reaches the server" in `ARCHITECTURE.md`, and register this plan in `docs/plans/index.md`. | `docs/testing.md`, `ARCHITECTURE.md`, `AGENTS.md`, `docs/plans/index.md` | Complete | 0b2433b |
| 4 | Review round: shape guards on the two callers which index a decoded body, the authentication body kept out of its own failure messages, the forgotten-handler walk extended to every exception class `apiclient` defines plus a handler for `IncapableException`, and the excerpt helpers made private, bounded and safe for a terminal. | `apiclient.py`, `main.py`, both test files, `ARCHITECTURE.md`, `docs/testing.md` | Complete | 0b2433b |
| 5 | Push audit: `pre-commit run --all-files`, `tox -eflake8`, `tox -epy3`, and the mutation check from step 2's success criteria. | - | Complete | |

Every step landed in pull request
[#47](https://github.com/shakenfist/kerbside-client/pull/47), merged as
`0b2433b`. Step 5 records no `Merged` commit of its own: the push audit
ran before the push rather than as a change of its own, which is the
form `plan-push-audit-phase` describes.

Step 3 note: PR #46 rewrote the `## Documentation` sections of
`AGENTS.md` and `ARCHITECTURE.md`, and was open against `develop` when
this plan was written. It merged as `2bcf25c` first; step 3 touches
neither of those sections -- the status-to-exception table is elsewhere
in the file -- and the rebase onto it was clean.

### Push audit (step 5)

This repository has no `PUSH-AUDIT.md`, so step 5 ran the checklist
`plan-push-audit-phase` sets as the floor, over `0b2433b^1..0b2433b`
-- the whole of what landed, read against the merge's first parent. It
found nothing. The verdicts, in the shared block's order:

1. The landing is one merge commit with two parents, `f33b61a` and
   `ce36bae`, and was diffed against the first of them. The six commits
   it carries are `bcb8e39`, `074521f`, `ded8f95`, `6413043`, `6de83be`
   and `ce36bae`.
2. Nothing the diff added runs unattended. It touches no workflow, no
   cron, no timer and no self-update path; the nine files it changes
   are two modules, two test modules and five documents
   (`AGENTS.md`, `ARCHITECTURE.md`, `docs/testing.md`,
   `docs/plans/index.md` and this plan).
3. No secret or token entered the repository. The two credential
   shaped additions are a test dummy, `'sekrit-refresh'`, and
   `os.environ.get('OS_PASSWORD')`, which reads a credential rather
   than recording one. No IP address and no private hostname appears.
4. Nothing was removed or renamed, so there is no consumer to grep
   for. Against the first parent the diff adds
   `APIUnreachableException`, `_body_excerpt`, `_response_json` and
   `_request_json`, and takes no name away. Step 4's "excerpt helpers
   made private" is invisible from `develop` for a reason worth
   recording: `074521f` added them as `body_excerpt` and
   `response_json` and `6de83be` renamed both, so the public spelling
   existed only between two commits of the same branch and never
   reached a released interface.
5. The repository publishes to PyPI, and a broken change fails closed.
   `release.yml` has a `ci-gate` job which fails the release unless the
   named CI workflows succeeded on the tagged commit, and the same push
   and tag guard means a `workflow_dispatch` dry run publishes nothing.
   The diff changes no workflow, so that gate is what it already was.

One of step 5's claims is recorded rather than re-verified: the
mutation check over the new handlers and raise sites. It is in the
success criteria and the step ran it before the push, but a mutation
run leaves no artefact in the tree, so this close-out repeats the claim
without being able to confirm it. What the suite does keep honest is
the narrower half -- `test_every_exception_class_in_apiclient_is_caught`
in `test_main.py` walks every exception class the module defines, so
a handler cannot go missing again unnoticed.

`pre-commit run --all-files` and `tox -epy3` were re-run on `develop`
at `b9f5f0a` while writing this close-out, and both pass with the tree
unmodified.

## Success criteria

- `kerbside-client source list` with no `KERBSIDE_API_URL` prints one
  line and exits 1.
- The same command against a URL with nothing listening prints one line
  naming the URL and exits 1.
- The same command against a server returning 503 with an HTML body
  prints one line carrying the status and exits 1. This is the case the
  issue argues from and the one the issue's own patch would have
  missed, so it is the test that matters most.
- A `NameError` raised inside a command still prints a traceback. A
  test asserts this, because it is the thing a later well-meaning
  `except Exception` would break.
- Every new handler and every new raise site is covered by the
  mutation check: break each in turn, confirm a test fails, and confirm
  it is the right test. Use the `mutation-check` skill; the fix is
  small enough that there is no excuse for an untested branch.
- `docs/testing.md` no longer describes a known defect in this area,
  and no test in the suite asserts that an expected failure is
  uncaught.

## Future work

- `IncapableException` is dead (question 5). It survives this change
  with a handler, so it is a one-line message rather than a traceback
  the day something raises it, but nothing raises it. Filed as issue
  [#48](https://github.com/shakenfist/kerbside-client/issues/48).
- The two callers which index a decoded body check its shape; the
  endpoint payloads do not. A Kerbside which answers `/console` with
  an array of strings rather than of objects is still a traceback in
  `main.py`'s formatting. That is a version mismatch between client
  and server rather than "something which is not Kerbside answered",
  and pinning it would need a schema per endpoint, which is a change
  of its own.
- `--verbose` does not currently promise a traceback for a failure that
  is now a message. If one of these turns out to need debugging in the
  field, `LOG.exception` under `--verbose` is the obvious follow-up and
  is deliberately not in this change.
- Issue #37 (a pre-minted bearer token) touches `_authenticate()`,
  which step 1 also edits. Whichever lands second rebases.
