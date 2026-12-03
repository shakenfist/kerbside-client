# Testing kerbside-client

The suite lives in `kerbside_client/tests/unit/` and is run by
[stestr](https://stestr.readthedocs.io/) through tox, the same way
every other Shaken Fist Python project runs its tests.

```bash
tox -epy3                              # the whole suite
tox -epy3 -- test_main                 # one module
tox -epy3 -- SessionCommandTestCase    # one class
tox -ecover                            # coverage report, HTML in cover/
```

`tox -epy3` builds the package into its own environment first, so it
also proves the package still builds. It does not prove the built
package is complete: stestr runs from the checkout with `top_dir=./`,
so `import kerbside_client` finds the source tree ahead of the
installed copy, and a module missing from
`[tool.setuptools.packages.find]` would still import. `ci.yml` runs
exactly this command.

## What is tested, and what is mocked

Both modules are tested in full, and the boundary mocked in each case
is the one immediately outside the code under test:

| Module | Test file | Mocked |
|--------|-----------|--------|
| `apiclient.py` | `test_apiclient.py` | `requests.request`, and nothing else |
| `main.py` | `test_main.py` | `apiclient.Client`, and `subprocess.run` for the viewer |

Nothing mocks the system under test. `test_apiclient.py` lets the real
`Client` build the real URL, headers and body and asserts on what
`requests` was handed; `test_main.py` lets the real click commands do
the real formatting and asserts on what they printed.

`base.FakeResponse` stands in for `requests.Response` rather than a
`mock.Mock`, deliberately: a `Mock` answers to any attribute at all,
including ones the real class does not have, so a test written against
one can pass against a response object that could never exist.

### Invoking commands without a server

`main._client()` builds the API client when a command first asks for
one, and caches it on the click context. A test therefore puts a fake
there and the command never constructs anything, which is what keeps
these tests off the network. `CommandTestCase.invoke()` hands each
command the context object the group would have built:

```python
CliRunner().invoke(main.list_sources, [],
                   obj={'OUTPUT': 'pretty', 'CLIENT': fake_client})
```

Commands are invoked individually rather than through the `cli` group
because that is all the group would add: the group callback reads the
global options and stores them, and `obj=` supplies the result
directly.

`CliGroupTestCase` is the exception. It tests the callback and
`_client()` together, with `apiclient.Client` patched out and a
stand-in subcommand registered on the group whose whole body is a call
to `_client()` -- so that what is asserted is when a client is built,
how many are built, and what it was given.

## Module level state

Three globals outlive any one test, and a test that touches one has to
put it back. `base.ApiClientStateTestCase` and `base.MainStateTestCase`
do that; inherit from one of them rather than from `testtools.TestCase`
directly.

| Global | Mutated by | Why it matters |
|--------|------------|----------------|
| `apiclient.LOG` | `Client.__init__`, which replaces it outright when handed a logger and raises its level when `verbose` is set | A leaked DEBUG level makes every later test log |
| `apiclient.VERSION_CACHE` | `get_user_agent()`, which memoises the package version | A leaked value makes the version tests pass or fail depending on order |
| `main.CLIENT` | the `cli` group callback | Holds a mock alive past the test that made it |

`ApiClientStateTestCase` also attaches a `NullHandler` to
`apiclient.LOG` and clears `propagate`, so that the tests which do turn
on DEBUG logging do not emit through logging's handler of last resort,
which writes to stderr. Nothing attaches that output to the test that
produced it: per-test stdout and stderr capture comes from an
oslotest-style base class, which is also why the `OS_STDOUT_CAPTURE`
and `OS_STDERR_CAPTURE` variables in `tox.ini` have no effect here.

## Testing the package version

`get_user_agent()` reads `kerbside_client._version`, which
`setuptools_scm` writes at build time. Both halves of
`UserAgentTestCase._hide_version_module()` are needed to make that
import fail: once the submodule has been imported, `from
kerbside_client import _version` finds it as an *attribute of the
package* and never consults `sys.modules`, so the attribute has to be
removed as well as the `sys.modules` entry set to `None`. A tree that
has been `pip install`ed has been built, so this is the normal case,
not the exotic one.

## Expected failures, and the lack of them

No test is marked `self.expectFailure()` today. The suite was written
with four, one per known defect -- [#17][17], [#18][18], [#30][30] and
[#31][31] -- and all four have since been fixed, each change deleting
its own marker. That is the mechanism working rather than a convention
lapsing: testtools reports an expected failure that starts passing as
an unexpected success, which stestr fails the run on, so a fix cannot
land while still claiming the thing it fixed is broken.

[17]: https://github.com/shakenfist/kerbside-client/issues/17
[18]: https://github.com/shakenfist/kerbside-client/issues/18
[30]: https://github.com/shakenfist/kerbside-client/issues/30
[31]: https://github.com/shakenfist/kerbside-client/issues/31

Mark a newly found defect the same way: a test asserting what the
command should do, an `expectFailure` naming its issue, and a row here.

Two tests -- `EndpointTestCase.test_path_components_are_not_url_escaped`
and `GroupCatchExceptionsTestCase.test_an_unmapped_api_error_is_not_caught`
-- assert current behaviour that is defensible but surprising, and say
so in a comment. They are not expected failures, because nothing there
is yet decided to be wrong. The second is the nearest thing left to a
known defect: `GroupCatchExceptions` catches five `APIException`
subclasses by name, so a bare `APIException` -- a 502 or 503 from a
proxy in front of the API -- still reaches the user as a traceback, and
so does `UnconfiguredException` when a command that does need the
server is run without one. That is tracked as
[#45](https://github.com/shakenfist/kerbside-client/issues/45); when it
is fixed, both tests flip to asserting the message and the exit code.

## Tests that fail when the code grows

Two tests exist to notice new code rather than to check old code, and
both fail by design when something is added:

* `EndpointTestCase.test_every_public_method_is_covered` compares the
  public methods of `Client` against the endpoint table above it, so a
  new endpoint without a row fails.
* `CommandCoverageTestCase.test_every_command_has_tests` compares the
  registered click commands against a list, so a new subcommand fails
  until it is added -- and a new subcommand means three new output
  format branches, which is where the formatting bugs are.

Adding the row or the name is the fix; adding it without tests is
missing the point.

## Coverage

The suite covers 100% of `apiclient.py` and 99% of `main.py`. The
three uncovered lines in `main.py` are the bodies of the `source`,
`console` and `session` click groups, each of which is `pass`.
Coverage is not a target here -- see
[the fleet's test coverage standard](https://github.com/shakenfist/development/blob/main/docs/audits/test-coverage.md)
-- but a drop in it is worth explaining.
