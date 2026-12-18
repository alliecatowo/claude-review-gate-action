# Contributing

Thanks for helping. Bug reports, documentation fixes and pull requests are all welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Development

The engine is plain Python with no runtime dependencies. You need Python 3.10 or later.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The repository's own reviewer (`.github/approvabot`) and the evaluation cases have separate suites. They run against the engine commit pinned in `.github/workflows/approvabot-pr.yml`:

```bash
pin="$(sed -n 's/^ *ref: \([0-9a-f]\{40\}\)$/\1/p' .github/workflows/approvabot-pr.yml)"
mkdir engine && git archive "$pin" src/claude_review_gate | tar -x -C engine
python3 -m unittest discover -s .github/approvabot -v
python3 -m unittest discover -s evaluation -v
rm -rf engine
```

If you change a workflow or an example, also run `actionlint` and, if you have them, `jactionlint --strict-exit` and `zizmor --offline --pedantic .github/workflows/ .github/actions/`.

## Ground rules for changes

- **Fail closed.** A new check must produce `FAIL` with a reason code when it cannot verify something. It must never skip silently to a pass.
- **No new write permissions** in the review path. The review and gate jobs stay read-only.
- **Engine changes need a re-pin** before callers get them. See [docs/maintaining.md](docs/maintaining.md). Merge with a merge commit or fast-forward, never a squash, so pinned commits stay reachable.
- Add a test for every behaviour change.

## Pull requests

Keep each PR to one change, describe what it fixes and how you tested it, and link the issue. CI must pass. The owner-only ApprovaBot reviewer may comment on PRs from the owner. Its comments are advisory.

## License

By contributing, you agree that your contributions are dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at the user's option, as stated in the [README](README.md#license).
