# Keystroke Logger — v0.1 Implementation

## Goal

A CLI app that captures all keystrokes and prints them to the terminal. Flushes output to a file every 60 seconds. Used to validate that we can capture the text we want.

**Scope for v0.1:** Raw keystrokes only. No app awareness, no window context, no database. Just: type → print → flush.

---

## Technical Approach

### Stack
- Python 3.10+
- `pywin32` — Windows API access for keystroke capture
- `keyboard` — higher-level keyboard hook (fallback if pywin32 is too low-level)

### Architecture

```
Main thread: Keyboard hook (pywin32)
    ↓ keystroke events
Event buffer (list in memory)
    ↓ every keystroke
Print to stdout (real-time)
    ↓ every 60 seconds
Flush buffer to disk (append to daily log)
```

### Keystroke Capture

Two options, in order of preference:

**Option A: `keyboard` library (simplest)**
```python
import keyboard

def on_keypress(event):
    print(event.name, end='', flush=True)

keyboard.on_press(on_keypress)
keyboard.wait()
```

**Option B: `pywin32` low-level hooks**
If `keyboard` doesn't capture enough, use `SetWindowsHookEx` with `WH_KEYBOARD_LL`.

### Output Format

Each keystroke event prints:
```
[timestamp] KEY: <char or key_name>
```

Example output:
```
2026-04-18 09:15:23 KEY: h
2026-04-18 09:15:23 KEY: e
2026-04-18 09:15:23 KEY: l
2026-04-18 09:15:23 KEY: l
2026-04-18 09:15:23 KEY: o
```

### File Flush

Every 60 seconds, append buffered keystrokes to a daily log file:
```
logs/2026-04-18.log
```

Format: same as stdout. One event per line. Append-only.

### Startup

```bash
python logger.py
```

No arguments. Runs until Ctrl+C.

---

## File Structure

```
keystroke-logger/
├── logger.py           # Main entry point
├── requirements.txt    # pywin32 or keyboard
├── README.md           # How to run
└── logs/               # Created automatically, gitignored
    └── .gitkeep
```

---

## Success Criteria

1. ✅ Runs on Windows (native, not WSL)
2. ✅ Captures all keystrokes from any window
3. ✅ Prints to terminal in real-time
4. ✅ Flushes to file every 60 seconds
5. ✅ Creates `logs/YYYY-MM-DD.log` with timestamped keystrokes
6. ✅ Clean exit on Ctrl+C

---

## Future (v0.2+)

- Capture window title (active window tracking)
- Capture app name
- Capture modifier keys properly (Shift, Ctrl, etc.)
- Buffer more efficiently (batch DB inserts)

---

## Notes

- Must run on **real Windows** (not WSL) — keyboard hooks require Windows
- If running in a VM, may need elevated privileges
- Some games and secure inputs (password managers) may not be capturable — document this limitation
