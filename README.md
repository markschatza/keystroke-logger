# Keystroke Logger v0.1

A Windows CLI tool that captures typed text, paste events, mouse activity, and idle presence with app, window, and focused-control context.

## Requirements

- Python 3.10+
- `uv`
- Windows (native, not WSL) - keyboard hooks require Windows

## Run With uv

```bash
uv run keystroke-logger
```

`uv` will create an isolated environment and install the project dependencies automatically from `pyproject.toml`.

To emit detailed UI Automation neighborhood traces while testing generic context capture:

```bash
uv run keystroke-logger --debug-uia
```

The secret/password heuristics are configurable via [`heuristics.json`](C:/git/keystroke-lifecycle-tracker/keystroke-logger/heuristics.json). To use a different file:

```bash
uv run keystroke-logger --heuristics-config C:\path\to\heuristics.json
```

## Alternative Invocation

```bash
uv run python logger.py
```

## Autostart

The Windows login launcher lives at:

```text
scripts/start-keystroke-logger.ps1
```

It starts `logger.py` from the repo's `.venv`, writes startup stdout/stderr under `logs/`, and exits immediately if the logger is already running. On this machine, autostart is enabled with this per-user Startup folder shortcut:

```text
C:\Users\marks\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Keystroke Logger.lnk
```

Delete that shortcut to disable login autostart.

The logger will:
1. Start capturing typed bursts, clicks, scrolls, and paste events immediately
2. Attach the foreground app/window to each event
3. Attach focused-control context from Windows UI Automation when available
4. Emit idle `PRESENCE` heartbeats for the foreground window after inactivity
5. Append to `logs/YYYY-MM-DD.log`
6. Exit cleanly on Ctrl+C

## Output Format

```
2026-04-18 16:04:12 UIA | Codex | Codex | focus | group rid=42.7.3
2026-04-18 16:04:12 UIA | Codex | Codex | previous | button name="Toggle file tree" rid=42.7.2
2026-04-18 16:04:12 UIA | Codex | Codex | descendant[1] | edit name="Message \"Logger thread\"" value="What should I be seeing in the log..." rid=42.7.3.5
2026-04-18 15:57:10 TYPE | Codex | Codex | focus=edit name="Message \"Logger thread\"" value="Looking at the latest logs now..." top="Codex" | 31 chars | Looking at the latest logs now...
2026-04-18 15:57:26 PASTE INJECTED | Codex | Codex | focus=edit name="Message \"Logger thread\"" value="Summarize the last run..." top="Codex" | voice/Wispr Flow Helper | 24 chars | Summarize the last run...
2026-04-22 10:31:07 TYPE | WindowsTerminal | Ubuntu | focus=text name="Ubuntu" value="marks@Gamebook:/mnt/c/git/keystroke-logger$" nearby="Hermes summary: updated parser.py and logger.py | Tests: 22 passed | Next: verify terminal context capture" top="Ubuntu" | 18 chars | inspect the last diff
2026-04-18 16:01:14 CLICK | msedge | Pull Request #123 | focus=document name="Files changed" top="Pull Request #123" | button=left x=1042 y=611
2026-04-18 16:01:16 SCROLL | msedge | Pull Request #123 | focus=document name="Files changed" top="Pull Request #123" | events=6 net_delta=-720 direction=down start=(1040,615) end=(1044,912)
2026-04-18 16:02:00 PRESENCE | Teams | Weekly Sync | focus=document name="Meeting stage" top="Weekly Sync" | idle=60s
```

## Log Files

Logs are stored in the `logs/` directory with daily rotation:
```
logs/2026-04-18.log
logs/2026-04-19.log
...
```

## Context Notes

- The logger uses Windows UI Automation to inspect the currently focused control.
- Context quality varies by app. Native Windows apps usually expose better metadata than custom Electron or browser UIs.
- If UI Automation is unavailable for an app, the logger still records `TYPE` and `PASTE` events and falls back to `focus=unknown`.
- `CLICK`, `SCROLL`, and `PRESENCE` use the same app/window/focus context pipeline as text events, so passive review and meeting time stay visible in the logs.
- Scroll wheel activity is burst-combined by focused context and short idle gaps so continuous reading logs as one summary instead of one line per wheel tick.
- Terminal-like windows such as Windows Terminal, WSL tabs, and similar terminal apps use the visible buffer to derive a current prompt line as `value` and recent visible output as `nearby`.
- `--debug-uia` adds `UIA | ...` lines that dump the focused control, parent chain, siblings, and descendant candidates for debugging generic heuristics.
- Password/private-secret suppression uses a layered approach: password-field detection first, then app/window/control hints, then secret-pattern redaction before anything is written to stdout or disk.

## Limitations

- Must run on **real Windows** (not WSL) - keyboard hooks require Windows API
- UI Automation context is currently Windows-only
- If running in a VM, may need elevated privileges
- Some games and secure inputs (password managers) may not be capturable
- Requires administrator privileges for global keyboard capture on some systems

## Exit

Press `Ctrl+C` to stop. The logger will flush any remaining buffered keystrokes before exiting.
