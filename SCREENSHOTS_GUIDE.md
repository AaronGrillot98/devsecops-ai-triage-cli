# Screenshots Guide

A focused checklist of the screenshots that will make this repo look
real to a hiring reviewer. Each entry tells you what to capture, how to
get there, why it matters, and what to name the file.

Save every screenshot in a `screenshots/` directory at the repo root
(create it if it does not exist) and reference them from the README's
Example Outputs section if you want them visible on GitHub.

---

## 1. Repo homepage on GitHub

- **What to capture:** the full GitHub repo landing page after a push,
  including the README rendered with headings, badges (if any), and
  the file tree.
- **How to get there:** push the repo, open the repo URL in a browser,
  zoom to ~90% so the README and the file tree are both visible.
- **Why it matters:** the first impression a reviewer gets. Shows
  documentation quality at a glance.
- **Filename:** `screenshot-01-github-homepage.png`

## 2. Terminal — SARIF mock triage

- **What to capture:** the terminal showing the command and the first
  ~20 lines of the rendered report.
- **How to get there:**

  ```powershell
  python -m secai.cli sarif triage examples\sarif\sample.sarif --mock
  ```

- **Why it matters:** shows the CLI works end-to-end without an API key
  and produces real Markdown.
- **Filename:** `screenshot-02-sarif-mock-triage.png`

## 3. Terminal — Terraform mock review

- **What to capture:** the terminal showing the command and the
  remediation checklist at the bottom of the output.
- **How to get there:**

  ```powershell
  python -m secai.cli terraform review examples\terraform\main.tf --mock
  ```

- **Why it matters:** shows the Terraform parser surfaced concrete
  risks with line references and produced a checklist.
- **Filename:** `screenshot-03-terraform-mock-review.png`

## 4. Terminal — secret-scan mock triage (redaction visible)

- **What to capture:** the terminal showing the command and at least
  one redacted secret in the report table (e.g. `AKIA***E001`).
- **How to get there:**

  ```powershell
  python -m secai.cli secrets triage examples\secrets\gitleaks-sample.json --mock
  ```

- **Why it matters:** proves the redaction guarantee — no full secret
  values appear in the output.
- **Filename:** `screenshot-04-secrets-mock-triage-redaction.png`

## 5. Markdown report previewed in VS Code

- **What to capture:** the VS Code editor split-view showing the
  generated Markdown source on the left and the rendered preview on
  the right.
- **How to get there:**
  1. `python -m secai.cli sarif triage examples\sarif\sample.sarif --mock --save outputs\my-sarif.md`
  2. Open `outputs\my-sarif.md` in VS Code.
  3. Press `Ctrl+K V` to open the side-by-side Markdown preview.
- **Why it matters:** shows the report is clean Markdown that renders
  well in any standard viewer.
- **Filename:** `screenshot-05-vscode-markdown-preview.png`

## 6. `pytest tests/ -v` — all green

- **What to capture:** the bottom of a `pytest -v` run showing every
  test passing.
- **How to get there:**

  ```powershell
  pytest tests/ -v
  ```

- **Why it matters:** quick proof that the substantive test suite
  (parsers, prompt builders, CLI, output) is healthy.
- **Filename:** `screenshot-06-pytest-passing.png`

## 7. GitHub Actions CI — green run

- **What to capture:** the Actions tab on GitHub with a green
  checkmark next to the latest `CI` workflow run, with the three jobs
  (lint, typecheck, test) visible.
- **How to get there:** push a commit; wait for CI to finish; navigate
  to **Actions → CI → latest run**.
- **Why it matters:** demonstrates real CI integration, not just a
  YAML file in a folder.
- **Filename:** `screenshot-07-github-actions-ci-passing.png`

## 8. `claude-code/skills/` directory in the repo

- **What to capture:** the file tree (in VS Code or on GitHub) showing
  the `claude-code/skills/devsecops-triage/` directory with its
  `SKILL.md`, `prompts/`, and `examples/` subfolders expanded.
- **Why it matters:** shows the Claude Code asset design — not just a
  CLI, but a reusable skill and subagent.
- **Filename:** `screenshot-08-claude-code-skill-tree.png`
