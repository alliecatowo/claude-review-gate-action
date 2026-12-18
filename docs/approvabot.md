# ApprovaBot in this repository

This repository reviews its own pull requests with a stricter owner-only workflow. It is separate from the reusable workflows that other repositories call, and calling those workflows does not enable it.


The [local ApprovaBot workflow](.github/workflows/approvabot-pr.yml) runs after the offline policy tests pass on an owner-authored, non-draft pull request from this repository. The owner must also have triggered the test run. Forks and external contributions are excluded.

For eligible changes, ApprovaBot makes one bounded Anthropic call using workload identity federation. It sends the public diff and, when they fit, nearby unchanged lines from the merge base. A separate job posts one review tied to the exact head and base commits. This publisher cannot approve or merge, even if GitHub Actions approvals are enabled later.

New actionable findings appear on the affected lines. Findings that cannot be attached stay in a short review body. Clean runs, informational notes and repeated findings produce no public comment. The review run retains revision checks internally. See [examples](docs/review-examples.md) and the [evaluation cases](evaluation/cases.py).

To offer related evidence, the PR owner can put `ApprovaBot context: #11, #22` on the first line of the PR body. ApprovaBot resolves up to three public issues or PRs in this repository. References that fit the request budget send only their public number, kind, and title to Anthropic. Titles are treated as untrusted text. It can link a verified reference when a new actionable finding cites its exact title. With no opt-in line, the reviewer makes no related-reference lookups.

Run the local checks with Python 3.9 or later:

```bash
python3 -m unittest discover -s .github/approvabot
python3 -m unittest discover -s evaluation
```

Calling the reusable gate from another repository does not enable this local workflow or change the consumer’s approval settings.
