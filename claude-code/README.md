# Claude Code Assets

This directory packages the DevSecOps triage workflows as a Claude Code
**skill** and a reusable **subagent**. Drop them into your Claude Code
configuration to get the same triage capability inside an interactive
session — no Python install required.

## Contents

- `skills/devsecops-triage/SKILL.md` — the skill definition.
- `skills/devsecops-triage/prompts/` — individual Markdown prompt
  templates for SARIF, Terraform, secret-scan, and incident-writeup work.
- `skills/devsecops-triage/examples/workflow-example.md` — a worked
  example of using the skill end-to-end.
- `subagents/devsecops-triage-agent.md` — a reusable subagent definition
  that wraps the skill with stricter operating rules and escalation
  guidance.

## How to use

1. Copy the `skills/devsecops-triage/` directory into your project's
   `.claude/skills/` folder (or your user-level skills folder).
2. Copy `subagents/devsecops-triage-agent.md` into your subagent
   directory.
3. Reference the skill from a Claude Code session with
   `/devsecops-triage` or invoke the subagent by name.

The skill is designed to be useful in repositories that have SARIF, `.tf`
files, or Gitleaks output checked in. It does not require this CLI to be
installed — the Python CLI is one way to run the same workflows, the
Claude Code skill is another.
