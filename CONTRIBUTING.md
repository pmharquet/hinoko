# Contributing to hinoko

Bug reports, ideas and pull requests are welcome. Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Report a bug or suggest a change

Search the [issues](https://github.com/pmharquet/hinoko/issues?q=is%3Aissue) first. When one already covers it, add what you know there.

- A bug: the steps to reproduce it, what you expected, what happened, hinoko's version, the OS of the hub and the server, and the relevant logs.
- A change: the problem you hit, what you propose, and how to tell it is done.

A vulnerability never goes in an issue. See [SECURITY.md](SECURITY.md).

## Set up the dev stack

The dev stack runs in Docker with live reload. [Run the dev stack](docs/development.md#run-the-dev-stack) starts it.

## Make a change

1. Fork the repository, then branch from `dev`:

   ```sh
   git switch -c fix/agent-status-refresh origin/dev
   ```

   Name the branch `type/kebab-case-description`, with a type of [Conventional Commits](https://www.conventionalcommits.org): `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci` or `chore`.
2. Commit one precise change at a time, titled `type(scope): description` in lowercase, such as `fix(agent): refresh the status after a restart`.
3. Run the [checks](docs/development.md#checks) of the CI.
4. Open a pull request against `dev`. Fill in every section of its template, and add `Closes #N` for each issue it solves.

What a change brings with it:

- **UI text** goes through the i18n layer, in all 7 locales, in the same commit. It follows the [Writing](AGENTS.md#writing) and [Translations](AGENTS.md#translations) rules.
- **Docs** live in `README.md` and `docs/`, the only source of the docs site. A new environment variable goes in the table of [Configuration](docs/configuration.md).
- **A database migration** is a new file. A migration already on `dev` is never edited.

[AGENTS.md](AGENTS.md) holds every rule of the project, learned from past mistakes. They apply to people as much as to AI agents.

## Review

- CI must pass. A failure is fixed with a new commit on the branch.
- Answer each review comment with the commit that addresses it. The reviewer resolves the thread.
- When `dev` moves on, merge `origin/dev` into the branch. Never rebase or force-push a branch already pushed.
- A maintainer merges the pull request.

## License

By contributing, you agree that your work is licensed under the [Apache License 2.0](LICENSE), like the rest of hinoko.
