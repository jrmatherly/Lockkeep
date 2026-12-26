# Take part

Bug reports, corrections to the guides and code are all welcome.

- **A bug.** Open an [issue](https://github.com/jrmatherly/Lockkeep/issues/new/choose) with the bug form.
- **A security problem.** Don't open an issue. [SECURITY.md](SECURITY.md) says how to report it in private.
- **A large change.** Ask in an issue before you write it. A small correction needs no issue.

## Run the tests

You need Docker and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-groups
docker compose -f dev/docker-compose.yml up -d --wait postgres
export CONTROL_PLANE_TEST_DATABASE_URL=postgresql://postgres:dev@localhost:5434/cp_test
.venv/bin/python -m pytest -q
uvx flake8 app gateway tests scripts
```

Without the database variable, pytest skips the tests that need it, so read the count of skipped tests. Only
one test run at a time can use a database, because the tests empty its tables.

[Run the whole stack on your machine](dev/README.md) starts the console and a gateway with a sign-in provider
of their own. After a change to the setup, run `dev/check_setup.py` against that stack, with an empty database.

## Install the commit checks

Before your first commit, install the checks that look for secrets, and for real hosts and IDs. They need
[pre-commit](https://pre-commit.com/) and [gitleaks](https://github.com/gitleaks/gitleaks).

```bash
pre-commit install -t pre-commit -t commit-msg
export LEAK_CHECK_PUBLIC_ONLY=1
```

The second line tells the check that you don't have the project's extra rules. Run it again in each new
terminal, or add it to your shell's profile. Without it, a commit stops with `no private rules found`.

If a check refuses a host, use `example.com` instead. You can commit from any address. An address in the commit
message, such as in a `Signed-off-by` line, must be a GitHub `noreply` address. The `Co-authored-by` lines that
GitHub adds when it merges a pull request may have any address.

## Use example values only

The repository is public, and so is every commit message, pull request and issue. No real organization may be
recognizable from any of them.

- Use `example.com` hosts, `Example` names, documentation IP ranges such as `192.0.2.1`, and IDs that start
  with `00000000-0000-4000-8000-`.
- Never paste a value from a real install, not even into a test. Never paste a key.
- `scripts/leak_check.py` refuses other hosts and IDs. Add a host to `scripts/leak_allow.txt` only when it
  belongs to a public vendor or a standard, with a comment that says whose it is.
- Never commit with `--no-verify`.

To run the check on every file:

```bash
python3 scripts/leak_check.py --tree
```

## What a pull request needs

- **A test that failed before your change.** Write the test first.
- **The guide in the same pull request.** If your change makes a sentence in `README.md` or `docs/` wrong,
  correct that sentence.
- **Python lines of at most 99 characters.**
- **No new dependency without a question first.** Ask in the issue.
- **Passing checks.** GitHub runs the tests, flake8, gitleaks and the leak check on each pull
  request, and builds the console image and the Kubernetes manifests.

[CLAUDE.md](CLAUDE.md) lists the modules and the rules that the code depends on. It is written for coding agents,
and it helps people too.

## License

Lockkeep has the Apache License 2.0. You contribute your change under the same [license](LICENSE).
