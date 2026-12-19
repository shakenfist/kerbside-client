# Pointing the client at a server and authenticating

`kerbside-client` has no configuration file. Everything it needs comes
from the command line or the environment, and the environment is the
better place for anything secret.

| Setting | Option | Environment variable |
|---------|--------|----------------------|
| The Kerbside API server | `--apiurl` | `KERBSIDE_API_URL` |
| A bearer token | `--token` | `KERBSIDE_TOKEN` |
| A username and password | none | `OS_USERNAME` and `OS_PASSWORD` |

An option beats its environment variable when both are set.

## Two ways to authenticate

**A username and password.** With no token set, the client posts
`OS_USERNAME` and `OS_PASSWORD` to the server's `/auth` endpoint on its
first request and uses the token that comes back. If the server later
answers `401`, the client logs in once more and retries; a second
refusal is reported.

That endpoint is a Keystone bind, so this route needs a Kerbside
deployment with an OpenStack Keystone behind it. A deployment without
one -- a static source driver for a lab, a demo or a direct-qemu fleet
-- has no login at all yet
([shakenfist/kerbside#300](https://github.com/shakenfist/kerbside/issues/300)).

**A token you already hold.** Set `KERBSIDE_TOKEN` and the client sends
it as `Authorization: Bearer <token>` on every request, without calling
`/auth` and without reading `OS_USERNAME` or `OS_PASSWORD`. That is the
route for a deployment without Keystone, and for a script or CI job
that should not keep a password in its environment:

```bash
export KERBSIDE_API_URL=http://127.0.0.1:13002/api
export KERBSIDE_TOKEN="$(cat kerbside-api-token.txt)"
kerbside-client console list
```

On a deployment whose sources are all static, `kerbside demo token`
mints one on the server; its `--output` writes it to a file readable
only by its owner, which avoids the startup chatter that ends up in a
`$(...)` capture of stdout. The Kerbside installation guide's
[Where the token comes from](https://github.com/shakenfist/kerbside/blob/develop/docs/installation.md#where-the-token-comes-from)
explains why that command exists.

A token cannot be renewed by the client, so when the server refuses
it -- most often because it has expired -- the command fails with the
server's reason, for example `Not authenticated: token expired`.
A token lasts as long as the server's `API_TOKEN_DURATION` setting
(an hour unless it is changed) or whatever duration it was minted
with; mint another and set it again.

An empty `KERBSIDE_TOKEN` counts as unset, and the client falls back to
the username and password.

## Prefer the environment variable to the option

`--token` exists for symmetry with `--apiurl`, but anything on a
command line is visible to every user on the machine through the
process list, and usually lands in shell history too. Use
`KERBSIDE_TOKEN` unless the machine is yours alone.

The client never logs the token, even under `--verbose`: the debug
output records the requests it makes but not their headers.
