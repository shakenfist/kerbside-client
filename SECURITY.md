<!-- Everything outside the per-repository markers below is shared fleet text; change it in
shakenfist/development, not here. -->
# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately, through GitHub's
private vulnerability reporting:

<https://github.com/shakenfist/kerbside-client/security/advisories/new>

The same form is behind the **Report a vulnerability** button on the
repository's **Security** tab. Please do not report a vulnerability in
a public issue, pull request or discussion: those are visible to
everyone the moment they are posted.

A useful report says:

* which release, version or commit you found the problem in;
* what the problem is, and what an attacker could do with it;
* how to reproduce it, as precisely as you can;
* whether anyone else knows about it, and whether you intend to
  publish it yourself; and
* how you would like to be credited, if at all.

If you are not sure whether something is a security problem, report it
privately anyway. We would much rather close a private report than
find a vulnerability described in a public issue.

This policy covers the code in this repository. It does not cover
deployments of that code run by other people: a problem specific to
one of those belongs with whoever operates it.

## What happens next

Shaken Fist is a small project maintained by volunteers, so these are
best-effort commitments rather than guarantees. They are the ones we
work to:

* We will acknowledge your report within five business days.
* Within 14 days of the report we will tell you whether we consider it
  a vulnerability, and how severe we think it is.
* We will keep you informed while we work on a fix, and may ask you to
  help confirm that it works.
* We will develop the fix in private, then publish the fix, a release
  carrying it and a GitHub security advisory together. We request a
  CVE identifier through GitHub for each advisory we publish.
* We will credit you in the advisory, unless you ask us not to.

We follow coordinated disclosure, with a default embargo of 90 days
from the report. If a fix is ready sooner we will publish sooner. If a
fix needs longer, we will tell you before the 90 days are up and agree
a new date with you. If a vulnerability is being actively exploited,
or is already public, we may publish before the embargo ends, and will
tell you first.

If you have heard nothing after five business days, please open a
public issue saying that you have sent a private report and would like
someone to look at it. Say only that a report exists, not what it is
about.

Published advisories are listed at
<https://github.com/shakenfist/kerbside-client/security/advisories>.

<!-- per-repository section: begin -->
## Supported versions

| Version | Supported |
|---------|-----------|
| The latest release series, as listed on the [releases page](https://github.com/shakenfist/kerbside-client/releases) | Yes |
| `develop` | Yes |
| Older release series | No: please upgrade |

Fixes land on `develop` first, and ship in a release of the latest
series to PyPI as `kerbside-client`. Nothing has been released yet, so
in practice the supported version is `develop`: install from a git
checkout until the first tag.

## Scope

This repository is a client: a Python library and the
`kerbside-client` command line tool, both of which run on the caller's
own machine, hold that caller's Kerbside credentials and talk to a
server they do not control. A vulnerability here is therefore something
that leaks those credentials or a console token, or that lets a
server's answer do more to the machine running the client than print
or hand a `.vv` file to the viewer. For example:

* `OS_PASSWORD`, or the bearer token the client is issued for it,
  reaching somewhere another local user or a shared log can read it.
  `--verbose` deliberately prints response bodies, including the `.vv`
  and its console token, to the terminal of the user who asked for it,
  which is not a leak;
* a `.vv` file, which carries a single use console token, being
  readable by another local user. The client creates a regular file
  `0600` whether or not `--output` names it; see
  [connecting to a console](https://github.com/shakenfist/kerbside-client/blob/develop/ARCHITECTURE.md#connecting-to-a-console);
  and
* server-supplied data reaching the shell, or the viewer's command
  line, rather than only the `.vv` file the viewer reads.

These are not vulnerabilities in this repository:

* a trust boundary the *server* is supposed to enforce: reaching a
  console without authority, a console token honoured twice, or a
  source credential served in an API response. Those are Kerbside's,
  and belong in
  [its own policy](https://github.com/shakenfist/kerbside/security/policy)
  even when the client is how you found them;
* anything that needs the ability to run code as the user, or to set
  their environment: the client reads its credentials and API URL from
  the environment, and trusts the account it runs as;
* what `--execute` runs. It is a command line the caller gives, and the
  client passes it to the shell as written, on purpose;
* an API URL given as `http://`, to which the client sends the
  credentials in the clear as asked. Certificates for `https://` are
  verified, with no option here to turn that off; and
* a vulnerability in a dependency or in the SPICE viewer, unless this
  client's use of it is the cause. Please report those to the project
  that owns the code.
<!-- per-repository section: end -->
