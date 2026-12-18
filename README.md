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
credentials in the `OS_USERNAME` and `OS_PASSWORD` environment
variables. What values to use is covered by the server's own
documentation.

## Documentation

* [Testing](https://github.com/shakenfist/kerbside-client/blob/develop/docs/testing.md)
  -- how the unit tests are structured, what they mock, and how a known
  defect is marked.
