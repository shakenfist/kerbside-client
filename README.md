# Kerbside, a SPICE VDI proxy

This repository is the command line and REST API client for the Kerbside
project. Refer to https://github.com/shakenfist/kerbside for further details.

## Installation

```bash
pip install kerbside-client
```

That works from the first release onward. To run work that has not
been released yet, or until that release is tagged, install from a
checkout instead:

```bash
pip install git+https://github.com/shakenfist/kerbside-client@develop
```

The package installs a `kerbside-client` command. It needs the URL of a
Kerbside API server, given as `--apiurl` or in `KERBSIDE_API_URL`, and
either a bearer token in `KERBSIDE_TOKEN` or credentials in the
`OS_USERNAME` and `OS_PASSWORD` environment variables. [Pointing the
client at a server](https://github.com/shakenfist/kerbside-client/blob/develop/docs/authentication.md)
says which to use; what values to give them is covered by the
server's own documentation.

## Documentation

* [Pointing the client at a server and authenticating](https://github.com/shakenfist/kerbside-client/blob/develop/docs/authentication.md)
  -- the server URL, and when to use a token rather than a password.
* [Testing](https://github.com/shakenfist/kerbside-client/blob/develop/docs/testing.md)
  -- how the unit tests are structured, what they mock, and how a known
  defect is marked.
* [Merging and releasing](https://github.com/shakenfist/kerbside-client/blob/develop/docs/releasing.md)
  -- the merge queue, cutting a release, and recovering from a failed one.
