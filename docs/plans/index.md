# Plans index

This page summarises every planning document in this repository in
chronological order. Master plans decompose work into numbered phases;
standalone plans track an issue, a follow-up or a design decision that
does not need phased execution. The conventions both follow are the
`plan-file-conventions` shared block, quoted in each plan file and
maintained in
[shakenfist/development](https://github.com/shakenfist/development/blob/main/templates/shared-blocks/plan-file-conventions.md).

There are no master plans yet.

## Standalone plans

| Date | Plan | Intent | Status |
|------|------|--------|--------|
| 2026-12-06 | [No expected failure reaches the user as a traceback](PLAN-exception-boundary.md) | Turn misconfiguration, an unreachable or unhealthy server, an unmapped status code and a non-JSON response into one line and exit 1, keeping tracebacks for defects (issue #45) | Awaiting review |
