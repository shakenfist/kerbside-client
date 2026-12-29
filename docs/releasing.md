# Merging and releasing

A release is a `v*` tag pushed to a commit on `develop` that CI has
passed. `release.yml` does the rest, stopping for a reviewer before it
signs or publishes anything. The one-time PyPI and GitHub configuration
is in
[`RELEASE-SETUP.md`](https://github.com/shakenfist/kerbside-client/blob/develop/RELEASE-SETUP.md),
and every step of it must be done before the first tag is pushed.

## Merging

Pull requests merge through a merge queue on `develop`. One can be
queued once "Can enqueue" passes; the queue then runs `ci.yml` again on
the commit it is about to merge, and merges only if "Can merge" passes.

`ci.yml` also runs on every push to `develop`, so a queued merge ends up
with two runs on the same commit, and a merge that bypassed the queue
still has one. The release gate judges all of them.

A new gating job in `ci.yml` goes in the `needs:` of both "Can enqueue"
and "Can merge", or the queue will not wait for it. An advisory job, as
`automated_reviewer` is, goes in neither, so that it cannot block a
merge. A skipped need satisfies "Can enqueue" but not "Can merge". The
queue must also stay serial (`max_entries_to_build: 1`),
because the concurrency group in `ci.yml` depends on it.

## Before tagging

* **Read `README.md` as a PyPI visitor would.** It becomes the project
  page, and a published page can only be corrected by another release.
* **Check that the package builds.** This runs the release build and its
  package checks, and publishes nothing:

  ```bash
  gh workflow run release.yml --ref develop
  ```

* **Check that CI has finished on the commit**, with every `push` and
  `merge_group` run successful:

  ```bash
  git fetch origin
  gh run list --workflow ci.yml --commit "$(git rev-parse origin/develop)"
  ```

## Tagging

The tag is the version: `setuptools_scm` derives one from the other, so
there is no version number to edit in the tree.

```bash
git tag v1.2.3 origin/develop
git push origin v1.2.3
```

Pushing and deleting a `v*` tag both need you on the `Release tags`
ruleset's bypass list; `RELEASE-SETUP.md` has the
`current_user_can_bypass` check.

`release.yml` then runs these jobs in order:

| Job | What it does |
|-----|--------------|
| `ci-gate` | Fails unless `ci.yml` succeeded on the tagged commit. There is no override |
| `build` | Builds the sdist and wheel, then checks them with `twine check` and `check-dist`, which rejects a wheel that is empty or contains tests |
| `sign-tag` | Waits for approval, then replaces the tag with a Sigstore-signed one and force-pushes it |
| `publish-pypi` | Waits for approval, then attests the packages and uploads them to PyPI |
| `github-release` | Creates the GitHub release, with generated notes and the packages attached |

`sign-tag` and `publish-pypi` each name the `release` environment and
run one after the other, so expect to be asked for approval twice.

## After the release

Install it somewhere clean. `version` needs no Kerbside server:

```bash
python3 -m venv /tmp/kerbside-client-check
/tmp/kerbside-client-check/bin/pip install kerbside-client==1.2.3
/tmp/kerbside-client-check/bin/kerbside-client version
```

The tag you pushed was replaced by the signed one, so update your local
copy with `git fetch --tags --force`. `RELEASE-SETUP.md` covers verifying
the signatures.

## When a release fails

What to do depends on whether `sign-tag` has run. Before it, nothing has
been signed or published and the tag can safely be moved. After it, the
tag is a signed object somebody may have verified, so never move or
re-push it.

| What failed | What to do |
|-------------|------------|
| `ci-gate`, because a CI run is still going | Wait for it, then re-run the `ci-gate` job |
| `ci-gate`, because a CI run on the commit failed or was cancelled | Re-run every failed run until it succeeds, then re-run the `ci-gate` job |
| `ci-gate`, because the commit is not one `develop` itself pointed at, such as a commit from inside a feature branch | Delete the tag, and tag the merge commit or a later one |
| `build` | Delete the tag, fix the problem through a pull request, and tag the commit that merges |
| `sign-tag`, before its final push, such as a denied or expired approval or a failed gitsign download | Nothing was signed, so use "Re-run failed jobs" |
| `sign-tag`, at the final push | Run `git fetch --tags --force && git cat-file -t v1.2.3`. If it prints `tag`, the signed tag landed: treat it as after `sign-tag`. If it prints `commit`, it did not: use "Re-run failed jobs". `git tag -v` is the separate signature check |
| `publish-pypi`, because PyPI rejected the trusted publisher | Fix the publisher configuration, then release the next version. A re-run could now succeed, but the signed tag already exists and the fleet burns the version rather than re-attempt it; see [`RELEASE-SETUP.md`](https://github.com/shakenfist/kerbside-client/blob/develop/RELEASE-SETUP.md) |
| `publish-pypi`, for any other reason, whether nothing was published or the upload succeeded and a later step failed | Use "Re-run failed jobs"; `skip-existing` makes a repeated upload safe |
| `github-release` | Use "Re-run failed jobs". The packages are already on PyPI |

Re-run jobs from the original run rather than dispatching the workflow:
a re-run keeps the tag push event the publishing jobs require, and a
dispatched run never publishes. Avoid "Re-run all jobs" once `sign-tag`
has succeeded, because it signs and force-pushes the tag again.

Deleting a tag means deleting it in both places:

```bash
git push origin :refs/tags/v1.2.3
git tag -d v1.2.3
```

How the gate decides is documented with the action, as
[`require-ci-success`](https://github.com/shakenfist/actions/blob/main/docs/actions.md#require-ci-success).
