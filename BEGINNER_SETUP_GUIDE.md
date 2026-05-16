# Beginner Setup Guide (Windows / PowerShell)

This guide assumes you have not used Python or Git on this machine
before. Every step is a literal PowerShell command you can copy.

---

## 1. Install Python 3.11 or newer

1. Open https://www.python.org/downloads/windows/ in a browser.
2. Download the latest **Python 3.11.x** or **3.12.x** installer.
3. **Important:** on the first screen of the installer, check the box
   labeled **"Add python.exe to PATH"** before clicking "Install Now".
4. After installation, open a new PowerShell window and verify:

```powershell
python --version
```

You should see something like `Python 3.11.9`. If you see
"`python` is not recognized", you did not check the PATH box — re-run
the installer and select **Modify**, then re-check the box.

## 2. Install Git

1. Download Git for Windows from https://git-scm.com/download/win.
2. Accept the defaults during installation.
3. Verify in a new PowerShell window:

```powershell
git --version
```

## 3. Clone the repository

```powershell
cd $HOME\Desktop
git clone https://github.com/your-handle/devsecops-ai-triage-cli.git
cd devsecops-ai-triage-cli
```

## 4. Create a virtual environment

A virtual environment keeps this project's dependencies separate from
everything else on your machine.

```powershell
python -m venv .venv
```

## 5. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

Your prompt should now start with `(.venv)`.

If you get an error like
**"the file cannot be loaded because running scripts is disabled"**,
run this one-time fix in a new PowerShell window (you may need
"Run as Administrator"):

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Then activate again.

## 6. Install the project dependencies

```powershell
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

## 7. Configure the API key (or skip for mock mode)

```powershell
copy .env.example .env
notepad .env
```

Replace `your-api-key-here` with your Anthropic API key. Save and close.

**If you do not have an API key**, leave the file as-is and use the
`--mock` flag on every command. Mock mode runs the parser pipeline and
returns a deterministic, pre-written response — perfect for demos.

## 8. Run a mock command

```powershell
python -m secai.cli sarif triage examples\sarif\sample.sarif --mock
```

Expected output (first lines):

```
# SARIF Triage Report

## Executive Summary

- **Tool:** SecurityScanner v1.0.0
- **Total findings:** 8
- **Severity breakdown:** error: 2, warning: 3, note: 2, none: 1
...
```

Try the other workflows:

```powershell
python -m secai.cli terraform review examples\terraform\main.tf --mock
python -m secai.cli secrets triage examples\secrets\gitleaks-sample.json --mock
python -m secai.cli cve summarize CVE-2024-3094 --context examples\cve\xz-context.txt --mock
```

Save a report to disk with `--save`:

```powershell
python -m secai.cli sarif triage examples\sarif\sample.sarif --mock --save outputs\my-sarif-report.md
```

## 9. Run the tests

```powershell
pytest tests/ -v
```

You should see every test pass.

## Troubleshooting

### "Python not found" / "`python` is not recognized"

The Python installer's "Add to PATH" checkbox was not selected. Re-run
the installer, choose **Modify**, and check the box.

### "`Activate.ps1` cannot be loaded because running scripts is disabled"

Run the one-time PowerShell execution-policy fix from step 5.

### `ModuleNotFoundError: No module named 'secai'`

Your virtual environment is not active. Run
`.\.venv\Scripts\Activate.ps1` — your prompt should start with `(.venv)`.

### `Error: ANTHROPIC_API_KEY is not set`

Either add your API key to `.env`, or add `--mock` to your command.
This message is the expected behavior — it is intentionally not a
Python traceback.

### `pip install` fails with SSL or proxy errors

You are likely behind a corporate proxy. Set the environment variables
`HTTPS_PROXY` and `HTTP_PROXY` before running `pip install`, or talk
to your IT team for an approved Python mirror URL.

### Tests fail with "no such file" for the example inputs

Make sure you run pytest from the project root
(`devsecops-ai-triage-cli/`), not from inside the `tests/` folder.
