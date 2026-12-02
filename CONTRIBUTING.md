# Contributing to Uptight

Thanks for helping. Bug reports, fixes, docs and new checks are all welcome.

## Before you start

- **Bugs and small fixes:** open a pull request directly.
- **New features or larger changes:** open an issue first, so we can agree on the approach before you spend time on it.
- **Security problems:** do not open a public issue. See [SECURITY.md](SECURITY.md).

## Contributor License Agreement

Uptight is open source under the AGPL v3, and is also sold as paid editions and under a commercial license. To keep both possible, every contributor signs the [Contributor License Agreement](CLA.md) once. You keep the copyright in your work; the agreement lets the project license it under the AGPL and under other terms.

When you open your first pull request, a bot asks you to sign by adding a comment. It takes a minute and covers all your future contributions.

## Development

You need Go (the version in `go.mod`), Node.js 22 and Docker.

```sh
make up          # the full stack on localhost:8091 with example checks
make test-short  # unit tests, no database
make test        # every test, including the PostgreSQL-backed ones (needs Docker)
make lint
cd web && npm test
```

The README explains the configuration and every feature; the website and docs live in `site/`.

## Pull requests

- Keep each pull request to one change, with tests for new behaviour.
- `make test` and `npm test` (in `web/`) must pass.
- Update the README and `site/docs/` when you change behaviour someone would notice.
- Write commit messages that say what changed and why.
