# Contributing to LynexPT

Thanks for your interest in LynexPT. This project is small and young, so clear issues, focused
pull requests and good tests matter more than volume.

## Ground rules

- LynexPT is for **authorized** security assessment. Contributions must stay within that
  purpose: no exploitation modules, credential attacks, brute forcing, evasion of security
  controls, or destructive actions.
- **Never** include real scan output, credentials, API keys, customer or target names, or
  internal hostnames in issues, pull requests, fixtures or screenshots. Use `example.com`,
  `example.net`, `*.test` and documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`).
- Security vulnerabilities in LynexPT go through [SECURITY.md](SECURITY.md), not public issues.
- Be respectful — see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development environment

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), macOS or Linux.

```bash
uv sync --all-extras
```

```bash
uv run pytest
```

More: [docs/development.md](docs/development.md).

## Making a change

1. For anything beyond a small fix, open an issue first to agree on the approach.
2. Create a branch from `main`:
   - `fix/<short-description>` for bug fixes
   - `feat/<short-description>` for features
   - `docs/<short-description>` for documentation
   - `chore/<short-description>` for tooling and maintenance
3. Keep the change focused. Refactors and behaviour changes belong in separate pull requests.
4. Add or update tests. Security-relevant fixes require a regression test.
5. Update documentation and `CHANGELOG.md` (under *Unreleased*) when behaviour changes.

## Coding conventions

- Formatting and linting: Ruff (`uv run ruff format .`, `uv run ruff check .`), line length 100.
- Type annotations on new and changed functions.
- Run every external program through `ToolExecutionManager`; never `subprocess` with a shell.
- Treat all scanner output and target responses as untrusted input.
- Validate scope in the code that performs a network action; don't rely on the caller.
- Log with `lynexpt.core.logging.get_logger`; never log secrets — use the redaction helpers.
- Keep dependencies to a minimum; explain any new one in the pull request.

## Tests

- `uv run pytest` must pass. CI also runs Ruff, a dependency audit and a secret scan.
- Tests must not touch the network beyond loopback, call real LLM APIs, or depend on locally
  installed scanners. Mock them.

## Pull requests

- Describe what changed and why, and how you tested it.
- Link the issue it resolves.
- Keep commits meaningful; maintainers may squash on merge.
- Expect review comments; small, well-tested pull requests are reviewed fastest.

## Reporting bugs and proposing improvements

Use the issue templates. For bugs include the LynexPT version (`uv run lynexpt --version`), OS,
Python version, steps to reproduce against a test target you control, and the relevant
**redacted** log lines. For feature requests, describe the problem first, then the proposed
solution.

## License of contributions

LynexPT is licensed under the [Apache License, Version 2.0](LICENSE). Unless you explicitly
state otherwise, any contribution you intentionally submit for inclusion in the project is
licensed under the same terms, as described in section 5 of the license. Only submit code you
wrote yourself or that is available under a compatible license, and say so in the pull request
when it includes third-party code.
