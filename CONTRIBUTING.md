# Contributing

Branch from `develop`. Commit subjects are Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, `style:`, `perf:`, `ci:`, `build:`). Merge `develop` into `main` with `--no-ff`.

## Changelog

Towncrier owns `CHANGELOG.md`. Do not edit it in a pull request. Add one fragment under `changelog.d/`, named `<pull>.<type>.md`, or `+<slug>.<type>.md` when there is no pull request yet. `<type>` is one of `feature`, `bugfix`, `doc`, `removal`, or `misc`.

## Verification

`Cargo.toml` sets `rust-version` to 1.88. From a clean tree:

```console
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
scripts/check-deny-log-stays-out.sh
cargo deny check
python3 scripts/check_workflow_pins.py
```

`scripts/check-deny-log-stays-out.sh` runs the tests and fails if they write a deny log under the state directory. `python3 scripts/check_workflow_pins.py` requires every `uses:` reference in `.github/workflows/` to be a 40-character commit SHA.

## Where a rule lives

| Rules | Module |
|---|---|
| `sudo`, `curl-pipe-shell`, `decoded-pipe-shell`, `raw-disk`, `rm-rf-outside-tmp`, `session-kill`, and the walk over a line | `src/table.rs` |
| Force pushes, deleted remote branches, rewritten history | `src/git.rs` |
| Local work git cannot give back, and deletes by `find`, `xargs`, `mv` and `rsync` | `src/harm.rs` |
| `reads-credential`, and `credential-mention` in an inline program | `src/credential.rs`, `src/ask.rs` |
| `seat-guard-path`, and the files a command writes | `src/guard.rs`, `src/writes.rs` |
| `reverse-shell`, `container-escape`, `persistence-tamper` | `src/agentic.rs` |
| `unicode-*`, `terminal-escape-injection` | `src/unicode.rs` |
| What is text and no command: here-documents, patches, quoted operators | `src/heredoc.rs`, `src/text.rs` |
| What a Python program runs, and the text it only holds | `src/python.rs` |
| The pack of phronesis | `src/seat.rs` |
| `check-mail` | `src/mail.rs`, `src/envelope.rs` |
| `check-text` | `src/context_sep.rs` |

`RULES` in `src/open.rs` lists every rule, and `sentence_for` there holds what a caller shows for it. `src/explain.rs` holds its category and what to do instead.

A new rule also needs a paragraph in `docs/orgmode/rules.org`, and a command it matches in `RULES_PAGE` of `scripts/doc_samples.py`. The samples check fails for a rule without one.

## Workflows

Every workflow under `.github/workflows/` pins each action to a full commit SHA and declares a top-level `permissions:` block.

## Security

Vulnerability reports follow [SECURITY.md](SECURITY.md). Do not open a public GitHub issue for them.
