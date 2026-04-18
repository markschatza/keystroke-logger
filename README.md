# Keystroke Logger v0.1

A simple CLI tool that captures all keystrokes and logs them with timestamps.

## Requirements

- Python 3.10+
- Windows (native, not WSL) — keyboard hooks require Windows
- `keyboard` library (auto-installed via requirements.txt)

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python logger.py
```

The logger will:
1. Start capturing keystrokes immediately
2. Print each keystroke to stdout with a timestamp
3. Flush to `logs/YYYY-MM-DD.log` every 60 seconds
4. Exit cleanly on Ctrl+C

## Output Format

```
2026-04-18 09:15:23 KEY: h
2026-04-18 09:15:23 KEY: e
2026-04-18 09:15:23 KEY: l
2026-04-18 09:15:23 KEY: l
2026-04-18 09:15:23 KEY: o
```

## Log Files

Logs are stored in the `logs/` directory with daily rotation:
```
logs/2026-04-18.log
logs/2026-04-19.log
...
```

## Limitations

- Must run on **real Windows** (not WSL) — keyboard hooks require Windows API
- If running in a VM, may need elevated privileges
- Some games and secure inputs (password managers) may not be capturable
- Requires administrator privileges for global keyboard capture on some systems

## Exit

Press `Ctrl+C` to stop. The logger will flush any remaining buffered keystrokes before exiting.
