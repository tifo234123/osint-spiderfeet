# Pull request

## Scope

<!-- What this PR changes, and what it deliberately does not. Link the backlog item (PR-NN). -->

## Acceptance criteria checked

- [ ] Criterion from the backlog item, with the command or click path that proves it
- [ ] `make up` reaches a healthy stack
- [ ] `make test` green
- [ ] `make lint` and `make typecheck` green

## AGENTS USED

At least six, one row per role. Model ids come from `.env`; no version string is hard-coded in source.

| Role | Model | What it produced |
|---|---|---|
| ARCHITECT | | |
| SCOUT | | |
| IMPLEMENTER-CORE | | |
| IMPLEMENTER-SURFACE | | |
| CORPUS-ANALYST | | |
| VERIFIER | | |
| REVIEWER | | |
| REDTEAMER (only when the task scrapes or tests collection) | | |

## Evidence

<!-- Paste real output. Test summary, curl transcript, docker ps, screenshot path. -->

```text
$ make up
...
$ curl -s localhost:8000/health/ready
...
```

## Migrations

<!-- Alembic revision ids, up and down verified. "None" when the PR does not touch the schema. -->

## Rollback

<!-- Exact steps to undo: revert commit, alembic downgrade <rev>, compose down -v, feature flag. -->

## Risks

<!-- What can break, who notices, and what the blast radius is. -->
