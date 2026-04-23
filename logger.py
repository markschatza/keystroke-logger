#!/usr/bin/env python3
"""
Keystroke logger with manual typing, clipboard, and paste visibility.

What it logs:
- Buffered manual typing bursts
- Actual paste gestures (`Ctrl+V`, `Shift+Insert`)
- Heuristic speech-to-text auto-paste attribution (Wispr Flow, etc.)
- Focused-control context from Windows UI Automation when available
"""

from __future__ import annotations

import argparse
import atexit
import ctypes
from ctypes import wintypes
import json
import queue
import re
import signal
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import uiautomation as auto
except ImportError:
    auto = None


user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

ULONG_PTR = getattr(wintypes, "ULONG_PTR", ctypes.c_size_t)

WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
WM_LBUTTONDOWN = 0x0201
WM_RBUTTONDOWN = 0x0204
WM_MBUTTONDOWN = 0x0207
WM_MOUSEWHEEL = 0x020A
HC_ACTION = 0
LLKHF_INJECTED = 0x10
LLMHF_INJECTED = 0x01

VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_ESCAPE = 0x1B
VK_SPACE = 0x20
VK_INSERT = 0x2D
VK_DELETE = 0x2E
VK_V = 0x56

CF_UNICODETEXT = 13
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

LOGS_DIR = Path(__file__).parent / "logs"
VOICE_PROCESS_HINTS = (
    "wispr",
    "flow",
    "dictat",
    "speech",
    "voice",
    "whisper",
    "talon",
)

TERMINAL_APP_HINTS = (
    "windowsterminal",
    "terminal",
    "wezterm",
    "alacritty",
    "kitty",
    "iterm",
    "warp",
    "hyper",
    "tabby",
    "ubuntu",
    "wsl",
    "powershell",
    "cmd",
    "bash",
    "zsh",
    "fish",
    "tmux",
    "screen",
)

TERMINAL_SECRET_PROMPT_PATTERNS = (
    re.compile(r"(?i)\[sudo\].*password"),
    re.compile(r"(?i)\bpassword for\b"),
    re.compile(r"(?i)\bpassword:\s*$"),
    re.compile(r"(?i)\bpassphrase for\b"),
    re.compile(r"(?i)\benter passphrase\b"),
    re.compile(r"(?i)\bauthentication token\b"),
)
DEFAULT_HEURISTICS = {
    "voice_process_hints": [
        "wispr",
        "flow",
        "dictat",
        "speech",
        "voice",
        "whisper",
        "talon",
    ],
    "sensitive_app_hints": [
        "1password",
        "bitwarden",
        "keepass",
        "keepassxc",
        "proton pass",
        "protonpass",
        "nordpass",
        "keeper",
        "lastpass",
        "dashlane",
        "roboform",
        "enpass",
        "sticky password",
        "stickypassword",
        "logmeonce",
        "true key",
        "truekey",
        "icloud passwords",
        "google password manager",
        "microsoft authenticator",
        "authy",
        "okta",
        "duo",
        "yubico",
        "yubikey",
    ],
    "sensitive_title_hints": [
        "sign in",
        "log in",
        "signin",
        "login",
        "password",
        "passcode",
        "passkey",
        "password manager",
        "verification code",
        "verification token",
        "two-factor",
        "2fa",
        "multi-factor",
        "mfa",
        "otp",
        "one-time password",
        "one-time code",
        "authenticator",
        "security code",
        "recovery code",
        "backup code",
        "seed phrase",
        "mnemonic",
        "wallet key",
        "secret key",
        "api key",
        "private key",
        "access key",
        "client secret",
        "token",
        "ssh key",
        "passphrase",
    ],
    "sensitive_clipboard_source_hints": [
        "1password",
        "bitwarden",
        "keepass",
        "keepassxc",
        "proton pass",
        "protonpass",
        "nordpass",
        "keeper",
        "lastpass",
        "dashlane",
        "roboform",
        "enpass",
        "sticky password",
        "stickypassword",
        "logmeonce",
        "true key",
        "truekey",
        "icloud passwords",
        "google password manager",
        "microsoft authenticator",
        "authy",
        "okta",
        "duo",
        "yubico",
        "yubikey",
        "op",
        "gpg",
        "secretservice",
    ],
    "sensitive_control_hints": [
        "password",
        "passcode",
        "passkey",
        "verification code",
        "security code",
        "one-time code",
        "otp",
        "recovery code",
        "backup code",
        "seed phrase",
        "mnemonic",
        "private key",
        "api key",
        "client secret",
        "token",
        "secret",
    ],
    "secret_patterns": [
        {"name": "private_key_block", "pattern": r"-----BEGIN [A-Z ]*PRIVATE KEY-----"},
        {"name": "openssh_private_key", "pattern": r"-----BEGIN OPENSSH PRIVATE KEY-----"},
        {"name": "pgp_private_key", "pattern": r"-----BEGIN PGP PRIVATE KEY BLOCK-----"},
        {"name": "jwt", "pattern": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}\.[A-Za-z0-9._-]{8,}\b"},
        {"name": "github_pat", "pattern": r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"},
        {"name": "github_fine_grained_pat", "pattern": r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"},
        {"name": "openai_key", "pattern": r"\bsk-[A-Za-z0-9_-]{20,}\b"},
        {"name": "aws_access_key", "pattern": r"\bAKIA[0-9A-Z]{16}\b"},
        {"name": "slack_token", "pattern": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"},
        {"name": "stripe_live_key", "pattern": r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"},
        {"name": "google_api_key", "pattern": r"\bAIza[0-9A-Za-z\-_]{35}\b"},
        {"name": "sendgrid_api_key", "pattern": r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"},
        {"name": "twilio_api_key", "pattern": r"\bSK[0-9a-fA-F]{32}\b"},
        {"name": "shopify_access_token", "pattern": r"\bshpat_[a-fA-F0-9]{32}\b"},
        {"name": "npm_token", "pattern": r"\bnpm_[A-Za-z0-9]{20,}\b"},
        {"name": "mongodb_connection_string", "pattern": r"mongodb(?:\+srv)?:\/\/[^ \n\r\t\"']+:[^ \n\r\t\"']+@[^ \n\r\t\"']+"},
        {"name": "postgres_connection_string", "pattern": r"postgres(?:ql)?:\/\/[^ \n\r\t\"']+:[^ \n\r\t\"']+@[^ \n\r\t\"']+"},
        {"name": "mysql_connection_string", "pattern": r"mysql:\/\/[^ \n\r\t\"']+:[^ \n\r\t\"']+@[^ \n\r\t\"']+"},
        {"name": "http_basic_auth", "pattern": r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/=]{12,}"},
        {"name": "bearer_token", "pattern": r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}"},
        {"name": "password_assignment", "pattern": r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*['\"]?[^\s'\",;]{4,}"},
    ],
}
VOICE_PROCESS_HINTS = tuple(DEFAULT_HEURISTICS["voice_process_hints"])
SENSITIVE_APP_HINTS = tuple(DEFAULT_HEURISTICS["sensitive_app_hints"])
SENSITIVE_TITLE_HINTS = tuple(DEFAULT_HEURISTICS["sensitive_title_hints"])
SENSITIVE_CLIPBOARD_SOURCE_HINTS = tuple(DEFAULT_HEURISTICS["sensitive_clipboard_source_hints"])
SENSITIVE_CONTROL_HINTS = tuple(DEFAULT_HEURISTICS["sensitive_control_hints"])
SECRET_PATTERNS: tuple[tuple[str, re.Pattern], ...] = ()


def _compile_secret_patterns(pattern_defs: list[dict]) -> tuple[tuple[str, re.Pattern], ...]:
    compiled = []
    for item in pattern_defs:
        name = item["name"]
        pattern = item["pattern"]
        flags = 0
        if "(?i)" not in pattern and any(token in name for token in ("private_key",)):
            flags |= re.IGNORECASE
        compiled.append((name, re.compile(pattern, flags)))
    return tuple(compiled)


def _merge_list_config(base: list[str], override: object) -> tuple[str, ...]:
    if not isinstance(override, list):
        return tuple(base)
    merged = []
    seen = set()
    for item in [*base, *override]:
        if not isinstance(item, str):
            continue
        normalized = item.strip().lower()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        merged.append(normalized)
    return tuple(merged)


def load_heuristics_config(config_path: Optional[Path]) -> Optional[dict]:
    if not config_path or not config_path.exists():
        return None
    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Heuristics config must be a JSON object.")
    return data


def configure_heuristics(config_path: Optional[Path]) -> Optional[Path]:
    global VOICE_PROCESS_HINTS
    global SENSITIVE_APP_HINTS
    global SENSITIVE_TITLE_HINTS
    global SENSITIVE_CLIPBOARD_SOURCE_HINTS
    global SENSITIVE_CONTROL_HINTS
    global SECRET_PATTERNS

    loaded = load_heuristics_config(config_path)
    if not loaded:
        SECRET_PATTERNS = _compile_secret_patterns(DEFAULT_HEURISTICS["secret_patterns"])
        return None

    VOICE_PROCESS_HINTS = _merge_list_config(DEFAULT_HEURISTICS["voice_process_hints"], loaded.get("voice_process_hints"))
    SENSITIVE_APP_HINTS = _merge_list_config(DEFAULT_HEURISTICS["sensitive_app_hints"], loaded.get("sensitive_app_hints"))
    SENSITIVE_TITLE_HINTS = _merge_list_config(DEFAULT_HEURISTICS["sensitive_title_hints"], loaded.get("sensitive_title_hints"))
    SENSITIVE_CONTROL_HINTS = _merge_list_config(DEFAULT_HEURISTICS["sensitive_control_hints"], loaded.get("sensitive_control_hints"))
    SENSITIVE_CLIPBOARD_SOURCE_HINTS = _merge_list_config(
        DEFAULT_HEURISTICS["sensitive_clipboard_source_hints"],
        loaded.get("sensitive_clipboard_source_hints"),
    )

    pattern_defs = list(DEFAULT_HEURISTICS["secret_patterns"])
    extra_patterns = loaded.get("secret_patterns")
    if isinstance(extra_patterns, list):
        for item in extra_patterns:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("pattern"), str):
                pattern_defs.append({"name": item["name"], "pattern": item["pattern"]})
    SECRET_PATTERNS = _compile_secret_patterns(pattern_defs)
    return config_path


configure_heuristics(None)


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", POINT),
        ("lPrivate", wintypes.DWORD),
    ]


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


LowLevelKeyboardProc = ctypes.WINFUNCTYPE(
    wintypes.LPARAM,
    ctypes.c_int,
    wintypes.WPARAM,
    wintypes.LPARAM,
)

LowLevelMouseProc = ctypes.WINFUNCTYPE(
    wintypes.LPARAM,
    ctypes.c_int,
    wintypes.WPARAM,
    wintypes.LPARAM,
)


user32.SetWindowsHookExW.argtypes = [ctypes.c_int, LowLevelKeyboardProc, wintypes.HINSTANCE, wintypes.DWORD]
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.CallNextHookEx.restype = wintypes.LPARAM
user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
user32.UnhookWindowsHookEx.restype = wintypes.BOOL
user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = wintypes.BOOL
user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.GetKeyboardState.argtypes = [ctypes.POINTER(ctypes.c_ubyte)]
user32.ToUnicodeEx.argtypes = [
    wintypes.UINT,
    wintypes.UINT,
    ctypes.POINTER(ctypes.c_ubyte),
    wintypes.LPWSTR,
    ctypes.c_int,
    wintypes.UINT,
    wintypes.HKL,
]
user32.GetKeyboardLayout.argtypes = [wintypes.DWORD]
user32.GetKeyboardLayout.restype = wintypes.HKL
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
user32.GetClipboardOwner.restype = wintypes.HWND
user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.restype = wintypes.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = wintypes.HANDLE

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalLock.restype = wintypes.LPVOID
kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
kernel32.GlobalUnlock.restype = wintypes.BOOL


def preview_text(text: str, limit: int = 80) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + "..."


def sanitize_log_field(text: str) -> str:
    return text.replace("|", "/").replace("\r", " ").replace("\n", " ").strip()


def quote_log_value(text: str) -> str:
    return sanitize_log_field(text).replace('"', '\\"')


def now_timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_log_path() -> Path:
    today = datetime.now().strftime("%Y-%m-%d")
    return LOGS_DIR / f"{today}.log"


def get_process_path(pid: int) -> str:
    if not pid:
        return ""
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
        return buf.value if ok else ""
    finally:
        kernel32.CloseHandle(handle)


def get_foreground_context() -> tuple[str, str]:
    hwnd = user32.GetForegroundWindow()
    title_len = user32.GetWindowTextLengthW(hwnd)
    title_buf = ctypes.create_unicode_buffer(title_len + 1)
    user32.GetWindowTextW(hwnd, title_buf, title_len + 1)
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    app_path = get_process_path(pid.value)
    app_name = Path(app_path).stem if app_path else f"pid-{pid.value}"
    return title_buf.value, app_name


def read_clipboard_text() -> str:
    if not user32.OpenClipboard(None):
        return ""
    try:
        if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def get_clipboard_owner_process() -> tuple[str, str]:
    owner = user32.GetClipboardOwner()
    if not owner:
        return "", ""
    pid = wintypes.DWORD()
    user32.GetWindowThreadProcessId(owner, ctypes.byref(pid))
    app_path = get_process_path(pid.value)
    return (Path(app_path).stem if app_path else "", app_path)


def infer_paste_source(owner_app: str, owner_path: str) -> tuple[str, str]:
    haystack = f"{owner_app} {owner_path}".lower()
    if any(hint in haystack for hint in VOICE_PROCESS_HINTS):
        return ("voice", owner_app or Path(owner_path).stem)
    return ("clipboard", owner_app or Path(owner_path).stem)


def is_ctrl_down() -> bool:
    return bool(user32.GetAsyncKeyState(VK_CONTROL) & 0x8000)


def is_shift_down() -> bool:
    return bool(user32.GetAsyncKeyState(VK_SHIFT) & 0x8000)


def vk_to_text(vk_code: int, scan_code: int) -> str:
    if vk_code == VK_BACK:
        return ""
    if vk_code == VK_RETURN:
        return "\n"
    if vk_code == VK_TAB:
        return "\t"
    if vk_code == VK_SPACE:
        return " "
    if vk_code in (VK_SHIFT, VK_CONTROL, VK_MENU, VK_ESCAPE, VK_INSERT, VK_DELETE):
        return ""

    keyboard_state = (ctypes.c_ubyte * 256)()
    if not user32.GetKeyboardState(keyboard_state):
        return ""

    buf = ctypes.create_unicode_buffer(8)
    layout = user32.GetKeyboardLayout(0)
    rc = user32.ToUnicodeEx(vk_code, scan_code, keyboard_state, buf, len(buf), 0, layout)
    if rc > 0:
        return buf.value[:rc]
    return ""


@dataclass
class InputEvent:
    kind: str
    timestamp: float
    vk_code: int = 0
    scan_code: int = 0
    injected: bool = False
    mouse_x: int = 0
    mouse_y: int = 0
    mouse_delta: int = 0


@dataclass
class ClipboardSnapshot:
    text: str
    owner_app: str
    owner_path: str
    captured_at: float


@dataclass(frozen=True)
class FocusContext:
    app_name: str
    window_title: str
    top_level_name: str
    control_type: str
    control_name: str
    control_value: str
    nearby_text: str
    class_name: str
    is_password: bool
    ancestor_path: tuple[str, ...]
    runtime_id: tuple[int, ...]
    terminal_shell: str = ""
    terminal_cwd: str = ""

    @property
    def signature(self) -> tuple[str, str, tuple[int, ...], str]:
        return (self.app_name, self.window_title, self.runtime_id, self.control_name)


@dataclass(frozen=True)
class FocusDebugSnapshot:
    signature: tuple[str, str, tuple[int, ...], str]
    lines: tuple[str, ...]


def format_focus_context(context: Optional[FocusContext]) -> str:
    if context is None:
        return "focus=unknown"

    parts = [f"focus={sanitize_log_field(context.control_type) or 'unknown'}"]
    if context.control_name:
        parts.append(f'name="{preview_text(quote_log_value(context.control_name), 48)}"')
    if context.control_value:
        value_preview = preview_text(quote_log_value(context.control_value), 96)
        if value_preview and value_preview != preview_text(quote_log_value(context.control_name), 96):
            parts.append(f'value="{value_preview}"')
    if context.nearby_text:
        nearby_preview = preview_text(quote_log_value(context.nearby_text), 96)
        if nearby_preview and nearby_preview != preview_text(quote_log_value(context.control_value), 96):
            parts.append(f'nearby="{nearby_preview}"')
    if context.is_password:
        parts.append("password=true")
    if context.ancestor_path:
        parts.append(f'ancestors="{quote_log_value(" > ".join(context.ancestor_path))}"')
    top_level = context.top_level_name or context.window_title
    if top_level:
        parts.append(f'top="{preview_text(quote_log_value(top_level), 48)}"')
    if context.terminal_shell:
        parts.append(f'shell="{preview_text(quote_log_value(context.terminal_shell), 24)}"')
    if context.terminal_cwd:
        parts.append(f'cwd="{preview_text(quote_log_value(context.terminal_cwd), 72)}"')
    return " ".join(parts)


def _normalize_control_type(control_type_name: str) -> str:
    cleaned = sanitize_log_field(control_type_name or "")
    if cleaned.endswith("Control"):
        cleaned = cleaned[:-7]
    return cleaned.lower()


def _extract_control_value(control) -> str:
    for getter_name, attr_name in (
        ("GetValuePattern", "Value"),
        ("GetLegacyIAccessiblePattern", "Value"),
    ):
        try:
            pattern = getattr(control, getter_name)()
        except Exception:
            continue
        if not pattern:
            continue
        value = getattr(pattern, attr_name, "")
        if isinstance(value, str) and value.strip():
            return value

    try:
        pattern = control.GetTextPattern()
    except Exception:
        return ""
    if not pattern:
        return ""
    try:
        document_range = pattern.DocumentRange
        if document_range:
            value = document_range.GetText(160)
            if isinstance(value, str) and value.strip():
                return value
    except Exception:
        return ""
    return ""


def _extract_is_password(control) -> bool:
    for attr_name in ("IsPassword",):
        try:
            value = getattr(control, attr_name)
            if callable(value):
                value = value()
            if value is not None:
                return bool(value)
        except Exception:
            continue
    return False


def _control_runtime_id(control) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in control.GetRuntimeId())
    except Exception:
        return ()


def _contains_sensitive_hint(text: str, hints: tuple[str, ...]) -> bool:
    haystack = sanitize_log_field(text).lower()
    return any(hint in haystack for hint in hints)


def is_sensitive_context(app_name: str, window_title: str, focus_context: Optional[FocusContext]) -> tuple[bool, str]:
    if focus_context and focus_context.is_password:
        return True, "password_field"

    if _contains_sensitive_hint(app_name, SENSITIVE_APP_HINTS):
        return True, "sensitive_app"

    if _contains_sensitive_hint(window_title, SENSITIVE_TITLE_HINTS):
        return True, "sensitive_window"

    if focus_context:
        joined = " ".join(
            part
            for part in (
                focus_context.control_name,
                focus_context.control_value,
                focus_context.nearby_text,
                focus_context.class_name,
                " ".join(focus_context.ancestor_path),
                focus_context.top_level_name,
            )
            if part
        )
        if _contains_sensitive_hint(joined, SENSITIVE_TITLE_HINTS + SENSITIVE_CONTROL_HINTS):
            return True, "sensitive_focus"

    return False, ""


def is_sensitive_clipboard_source(owner_app: str, owner_path: str) -> bool:
    return _contains_sensitive_hint(f"{owner_app} {owner_path}", SENSITIVE_CLIPBOARD_SOURCE_HINTS)


def redact_sensitive_text(text: str) -> tuple[str, Optional[str]]:
    if not text:
        return text, None

    for reason, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return "[REDACTED_SECRET]", reason

    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 24:
        unique_chars = len(set(compact))
        if unique_chars >= 12 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            return "[REDACTED_SECRET]", "high_entropy_token"

    return text, None


def _describe_control(control, value_limit: int = 80) -> str:
    if not control:
        return "missing"

    control_type = _normalize_control_type(getattr(control, "ControlTypeName", "") or "")
    name = sanitize_log_field(getattr(control, "Name", "") or "")
    class_name = sanitize_log_field(getattr(control, "ClassName", "") or "")
    automation_id = sanitize_log_field(getattr(control, "AutomationId", "") or "")
    value = sanitize_log_field(_extract_control_value(control))
    runtime_id = ".".join(str(part) for part in _control_runtime_id(control))

    parts = [control_type or "unknown"]
    if name:
        parts.append(f'name="{preview_text(quote_log_value(name), 40)}"')
    if value:
        parts.append(f'value="{preview_text(quote_log_value(value), value_limit)}"')
    if class_name:
        parts.append(f'class="{preview_text(quote_log_value(class_name), 24)}"')
    if automation_id:
        parts.append(f'autoid="{preview_text(quote_log_value(automation_id), 24)}"')
    if runtime_id:
        parts.append(f"rid={runtime_id}")
    return " ".join(parts)


def _is_terminal_like(app_name: str, window_title: str, control_type: str, class_name: str, top_level_name: str) -> bool:
    haystack = " ".join(
        part.lower()
        for part in (app_name, window_title, control_type, class_name, top_level_name)
        if part
    )
    if "termcontrol" in haystack:
        return True
    return any(hint in haystack for hint in TERMINAL_APP_HINTS)


def _normalize_terminal_lines(text: str) -> list[str]:
    if not text:
        return []
    lines = []
    for raw_line in text.replace("\r", "\n").split("\n"):
        cleaned = sanitize_log_field(raw_line)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        if cleaned:
            lines.append(cleaned)
    return lines


def _looks_like_terminal_prompt(line: str) -> bool:
    if not line:
        return False
    prompt_patterns = (
        r"^PS [A-Za-z]:\\.*>$",
        r"^[^\s]+@[^\s:]+:.*[$#]$",
        r"^.+[>$#]$",
        r"^❯ .+$",
        r"^\(.+\)\s*.+[>$#]$",
    )
    return any(re.match(pattern, line) for pattern in prompt_patterns)


def _extract_terminal_context(visible_text: str) -> tuple[str, str]:
    lines = _normalize_terminal_lines(visible_text)
    if not lines:
        return "", ""

    recent_lines = lines[-12:]
    prompt_index = -1
    for index in range(len(recent_lines) - 1, -1, -1):
        if _looks_like_terminal_prompt(recent_lines[index]):
            prompt_index = index
            break

    current_line = recent_lines[-1]
    if prompt_index >= 0:
        current_line = recent_lines[prompt_index]

    nearby_candidates = []
    for line in reversed(recent_lines[: prompt_index if prompt_index >= 0 else len(recent_lines) - 1]):
        if line == current_line:
            continue
        if nearby_candidates and nearby_candidates[-1] == line:
            continue
        nearby_candidates.append(line)
        if len(nearby_candidates) >= 4:
            break

    nearby_candidates.reverse()
    nearby_text = " | ".join(nearby_candidates)
    return current_line, nearby_text


def _extract_terminal_metadata(current_line: str, nearby_text: str = "") -> tuple[str, str]:
    shell = ""
    cwd = ""
    line = sanitize_log_field(current_line or "")

    powershell_match = re.match(r"^PS\s+([A-Za-z]:\\.+?)>$", line)
    if powershell_match:
        return "powershell", powershell_match.group(1)

    posix_line = line
    venv_match = re.match(r"^\(([^)]+)\)\s*(.+)$", line)
    if venv_match:
        posix_line = venv_match.group(2)

    posix_match = re.match(r"^[^\s@]+@[^\s:]+:(.+?)[#$]$", posix_line)
    if posix_match:
        shell = "posix_shell"
        cwd = posix_match.group(1).strip()
        return shell, cwd

    nearby_haystack = " ".join(part for part in (line, nearby_text) if part).lower()
    if any(token in nearby_haystack for token in ("ubuntu", "wsl", "/mnt/", "/home/", "bash", "zsh", "fish")):
        shell = "posix_shell"
    elif any(token in nearby_haystack for token in ("powershell", "pwsh", "windows powershell")):
        shell = "powershell"

    return shell, cwd


def _contains_terminal_secret_prompt(*parts: str) -> bool:
    haystack = "\n".join(part for part in parts if part)
    return any(pattern.search(haystack) for pattern in TERMINAL_SECRET_PROMPT_PATTERNS)


def _should_redact_hidden_terminal_input(
    text: str,
    app_name: str,
    window_title: str,
    focus_context: Optional[FocusContext],
) -> bool:
    if not focus_context:
        return False
    if not _is_terminal_like(
        app_name=app_name,
        window_title=window_title,
        control_type=focus_context.control_type,
        class_name=focus_context.class_name,
        top_level_name=focus_context.top_level_name,
    ):
        return False

    stripped = text.strip()
    if len(stripped) < 4 or any(ch.isspace() for ch in stripped):
        return False
    if not re.fullmatch(r"[A-Za-z0-9!@#$%^&*()_+\-=\[\]{};':\",./<>?\\|`~]+", stripped):
        return False

    visible_context = " ".join(
        part
        for part in (
            focus_context.control_name,
            focus_context.control_value,
            focus_context.nearby_text,
            focus_context.top_level_name,
        )
        if part
    ).lower()
    if stripped.lower() in visible_context:
        return False

    if _contains_terminal_secret_prompt(
        focus_context.control_name,
        focus_context.control_value,
        focus_context.nearby_text,
        focus_context.top_level_name,
    ):
        return True

    # Hidden password prompts in terminals often accept input without echoing it
    # into the visible buffer. Prefer over-redaction here to avoid credential leaks.
    return True


def _iter_descendants(control, max_nodes: int = 80):
    seen = set()
    queue_controls = []
    try:
        first_child = control.GetFirstChildControl()
    except Exception:
        first_child = None
    if first_child:
        queue_controls.append(first_child)

    count = 0
    while queue_controls and count < max_nodes:
        current = queue_controls.pop(0)
        runtime_id = _control_runtime_id(current)
        if runtime_id in seen:
            continue
        seen.add(runtime_id)
        count += 1
        yield current
        try:
            sibling = current.GetNextSiblingControl()
        except Exception:
            sibling = None
        if sibling:
            queue_controls.append(sibling)
        try:
            nested_child = current.GetFirstChildControl()
        except Exception:
            nested_child = None
        if nested_child:
            queue_controls.append(nested_child)


def _rank_descendant_text(control, focused_class_name: str) -> int:
    score = 0
    control_type = _normalize_control_type(getattr(control, "ControlTypeName", "") or "")
    name = sanitize_log_field(getattr(control, "Name", "") or "")
    value = sanitize_log_field(_extract_control_value(control))
    class_name = sanitize_log_field(getattr(control, "ClassName", "") or "")
    combined = f"{name} {value}".lower()

    if control_type in {"edit", "document"}:
        score += 5
    if control_type == "text":
        score += 4
    if value:
        score += min(len(value), 140) // 20 + 3
    if name:
        score += min(len(name), 140) // 24 + 1
    if "prosemirror" in focused_class_name.lower():
        if value:
            score += 8
        if control_type == "text":
            score += 4
    if "preview" in combined:
        score -= 6
    if any(token in class_name.lower() for token in ("placeholder", "button", "toolbar")):
        score -= 4
    return score


def _select_focus_text_candidates(control) -> tuple[str, str]:
    focused_class_name = sanitize_log_field(getattr(control, "ClassName", "") or "")
    descendants = []
    for descendant in _iter_descendants(control):
        name = sanitize_log_field(getattr(descendant, "Name", "") or "")
        value = sanitize_log_field(_extract_control_value(descendant))
        if not name and not value:
            continue
        descendants.append(
            (
                _rank_descendant_text(descendant, focused_class_name),
                _normalize_control_type(getattr(descendant, "ControlTypeName", "") or ""),
                name,
                value,
            )
        )

    descendants.sort(key=lambda item: item[0], reverse=True)
    primary_text = ""
    nearby_text = ""
    if descendants:
        _, _, best_name, best_value = descendants[0]
        primary_text = best_value or best_name

    for _, _, candidate_name, candidate_value in descendants[1:]:
        candidate_text = candidate_value or candidate_name
        if candidate_text and candidate_text != primary_text:
            nearby_text = candidate_text
            break

    return primary_text, nearby_text


class UIAutomationContextProvider:
    def __init__(self, cache_ttl_seconds: float = 0.25):
        self.cache_ttl_seconds = cache_ttl_seconds
        self.lock = threading.Lock()
        self.cached_context: Optional[FocusContext] = None
        self.cached_debug_snapshot: Optional[FocusDebugSnapshot] = None
        self.cached_at = 0.0
        self.thread_state = threading.local()

    def _ensure_thread_initialized(self) -> bool:
        if auto is None:
            return False
        initializer = getattr(self.thread_state, "uia_initializer", None)
        if initializer is not None:
            return True
        try:
            self.thread_state.uia_initializer = auto.UIAutomationInitializerInThread()
            return True
        except Exception:
            return False

    def capture(self, app_name: str, window_title: str) -> Optional[FocusContext]:
        if not self._ensure_thread_initialized():
            return None

        now = time.time()
        with self.lock:
            cached_context = self.cached_context
            if (
                cached_context is not None
                and now - self.cached_at <= self.cache_ttl_seconds
                and cached_context.app_name == app_name
                and cached_context.window_title == window_title
            ):
                return cached_context

        try:
            control = auto.GetFocusedControl()
            if not control:
                return None

            top_level_name = ""
            try:
                top_level = control.GetTopLevelControl()
                top_level_name = sanitize_log_field(getattr(top_level, "Name", "") or "")
            except Exception:
                top_level_name = ""

            ancestor_path: list[str] = []
            ancestor = control
            for _ in range(4):
                try:
                    ancestor = ancestor.GetParentControl()
                except Exception:
                    break
                if not ancestor:
                    break
                ancestor_name = sanitize_log_field(getattr(ancestor, "Name", "") or "")
                ancestor_type = _normalize_control_type(getattr(ancestor, "ControlTypeName", "") or "")
                if ancestor_name:
                    ancestor_path.append(f"{ancestor_type}:{preview_text(ancestor_name, 32)}")

            try:
                runtime_id = tuple(int(part) for part in control.GetRuntimeId())
            except Exception:
                runtime_id = ()

            control_name = sanitize_log_field(getattr(control, "Name", "") or "")
            control_value = sanitize_log_field(_extract_control_value(control))
            nearby_text = ""
            control_type = _normalize_control_type(getattr(control, "ControlTypeName", "") or "")
            class_name = sanitize_log_field(getattr(control, "ClassName", "") or "")
            descendant_primary, descendant_nearby = _select_focus_text_candidates(control)
            if descendant_primary and (
                not control_value
                or control_type == "group"
            ):
                control_value = descendant_primary
            if descendant_nearby:
                nearby_text = descendant_nearby

            if _is_terminal_like(app_name, window_title, control_type, class_name, top_level_name):
                terminal_current, terminal_nearby = _extract_terminal_context(control_value or control_name)
                if terminal_current:
                    control_value = terminal_current
                if terminal_nearby:
                    nearby_text = terminal_nearby
                terminal_shell, terminal_cwd = _extract_terminal_metadata(control_value or control_name, nearby_text)
            else:
                terminal_shell, terminal_cwd = "", ""

            context = FocusContext(
                app_name=app_name,
                window_title=window_title,
                top_level_name=top_level_name,
                control_type=control_type,
                control_name=control_name,
                control_value=control_value,
                nearby_text=sanitize_log_field(nearby_text),
                class_name=class_name,
                is_password=_extract_is_password(control),
                ancestor_path=tuple(ancestor_path),
                runtime_id=runtime_id,
                terminal_shell=terminal_shell,
                terminal_cwd=terminal_cwd,
            )
        except Exception:
            return None

        with self.lock:
            self.cached_context = context
            self.cached_at = now
        return context

    def capture_debug_snapshot(
        self,
        app_name: str,
        window_title: str,
        force: bool = False,
    ) -> Optional[FocusDebugSnapshot]:
        if not self._ensure_thread_initialized():
            return None

        now = time.time()
        with self.lock:
            cached_debug_snapshot = self.cached_debug_snapshot
            if (
                not force
                and cached_debug_snapshot is not None
                and now - self.cached_at <= self.cache_ttl_seconds
                and cached_debug_snapshot.signature[:2] == (app_name, window_title)
            ):
                return cached_debug_snapshot

        try:
            control = auto.GetFocusedControl()
            if not control:
                return None

            lines = [f'focus | {_describe_control(control, value_limit=120)}']

            ancestor = control
            for depth in range(1, 5):
                try:
                    ancestor = ancestor.GetParentControl()
                except Exception:
                    break
                if not ancestor:
                    break
                lines.append(f'ancestor[{depth}] | {_describe_control(ancestor)}')

            for label, getter in (
                ("previous", control.GetPreviousSiblingControl),
                ("next", control.GetNextSiblingControl),
                ("first_child", control.GetFirstChildControl),
                ("last_child", control.GetLastChildControl),
            ):
                try:
                    neighbor = getter()
                except Exception:
                    continue
                if neighbor:
                    lines.append(f"{label} | {_describe_control(neighbor)}")

            descendants = []
            for current in _iter_descendants(control):
                description = _describe_control(current, value_limit=60)
                if 'name="' in description or 'value="' in description:
                    descendants.append(description)
                if len(descendants) >= 8:
                    break

            for index, description in enumerate(descendants, start=1):
                lines.append(f"descendant[{index}] | {description}")

            signature = (app_name, window_title, _control_runtime_id(control), sanitize_log_field(getattr(control, "Name", "") or ""))
            snapshot = FocusDebugSnapshot(signature=signature, lines=tuple(lines))
        except Exception as exc:
            snapshot = FocusDebugSnapshot(
                signature=(app_name, window_title, (), ""),
                lines=(f"error | {type(exc).__name__}: {sanitize_log_field(str(exc))}",),
            )

        with self.lock:
            self.cached_debug_snapshot = snapshot
            self.cached_at = now
        return snapshot


class LogWriter:
    def __init__(self) -> None:
        self.lock = threading.Lock()

    def write(self, line: str) -> None:
        print(line, flush=True)
        with self.lock:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with open(get_log_path(), "a", encoding="utf-8") as f:
                f.write(line + "\n")


class ManualBurstBuffer:
    def __init__(self, writer: LogWriter):
        self.writer = writer
        self.lock = threading.Lock()
        self.window_title = ""
        self.app_name = ""
        self.focus_signature: Optional[tuple[str, str, tuple[int, ...], str]] = None
        self.focus_context: Optional[FocusContext] = None
        self.last_event_at = 0.0
        self.chars: list[str] = []

    def append(
        self,
        text: str,
        window_title: str,
        app_name: str,
        focus_context: Optional[FocusContext],
        timestamp: float,
    ) -> None:
        if not text:
            return
        with self.lock:
            focus_signature = focus_context.signature if focus_context else None
            if self.window_title and (
                self.window_title != window_title
                or self.app_name != app_name
                or self.focus_signature != focus_signature
            ):
                self._flush_locked()
            self.window_title = window_title
            self.app_name = app_name
            self.focus_signature = focus_signature
            self.focus_context = focus_context
            self.chars.append(text)
            self.last_event_at = timestamp

    def backspace(
        self,
        window_title: str,
        app_name: str,
        focus_context: Optional[FocusContext],
        timestamp: float,
    ) -> None:
        with self.lock:
            focus_signature = focus_context.signature if focus_context else None
            if self.window_title and (
                self.window_title != window_title
                or self.app_name != app_name
                or self.focus_signature != focus_signature
            ):
                self._flush_locked()
            self.window_title = window_title
            self.app_name = app_name
            self.focus_signature = focus_signature
            self.focus_context = focus_context
            if self.chars:
                tail = self.chars[-1]
                if len(tail) <= 1:
                    self.chars.pop()
                else:
                    self.chars[-1] = tail[:-1]
            self.last_event_at = timestamp

    def flush_if_idle(self, idle_seconds: float) -> None:
        with self.lock:
            if self.chars and time.time() - self.last_event_at >= idle_seconds:
                self._flush_locked()

    def flush(self) -> None:
        with self.lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        if not self.chars:
            self.window_title = ""
            self.app_name = ""
            self.focus_signature = None
            self.focus_context = None
            self.last_event_at = 0.0
            return
        text = "".join(self.chars)
        context_segment = format_focus_context(self.focus_context)
        suppressed, suppression_reason = is_sensitive_context(self.app_name, self.window_title, self.focus_context)
        if suppressed:
            line = (
                f"{now_timestamp()} TYPE_REDACTED | {self.app_name} | {self.window_title} | "
                f"{context_segment} | reason={suppression_reason}"
            )
            self.writer.write(line)
            self.chars = []
            self.window_title = ""
            self.app_name = ""
            self.focus_signature = None
            self.focus_context = None
            self.last_event_at = 0.0
            return

        if _should_redact_hidden_terminal_input(text, self.app_name, self.window_title, self.focus_context):
            line = (
                f"{now_timestamp()} TYPE_REDACTED | {self.app_name} | {self.window_title} | "
                f"{context_segment} | reason=terminal_hidden_input"
            )
            self.writer.write(line)
            self.chars = []
            self.window_title = ""
            self.app_name = ""
            self.focus_signature = None
            self.focus_context = None
            self.last_event_at = 0.0
            return

        safe_text, redaction_reason = redact_sensitive_text(text)
        preview = preview_text(safe_text)
        if redaction_reason:
            line = (
                f"{now_timestamp()} TYPE_REDACTED | {self.app_name} | {self.window_title} | "
                f"{context_segment} | reason={redaction_reason} | {len(text)} chars | {preview}"
            )
        else:
            line = (
                f"{now_timestamp()} TYPE | {self.app_name} | {self.window_title} | "
                f"{context_segment} | {len(text)} chars | {preview}"
            )
        self.writer.write(line)
        self.chars = []
        self.window_title = ""
        self.app_name = ""
        self.focus_signature = None
        self.focus_context = None
        self.last_event_at = 0.0


class ScrollBurstBuffer:
    def __init__(self, writer: LogWriter, idle_seconds: float = 1.0):
        self.writer = writer
        self.idle_seconds = idle_seconds
        self.lock = threading.Lock()
        self.window_title = ""
        self.app_name = ""
        self.focus_signature: Optional[tuple[str, str, tuple[int, ...], str]] = None
        self.focus_context: Optional[FocusContext] = None
        self.injected = False
        self.last_event_at = 0.0
        self.first_x = 0
        self.first_y = 0
        self.last_x = 0
        self.last_y = 0
        self.total_delta = 0
        self.event_count = 0

    def append(
        self,
        window_title: str,
        app_name: str,
        focus_context: Optional[FocusContext],
        timestamp: float,
        mouse_x: int,
        mouse_y: int,
        mouse_delta: int,
        injected: bool = False,
    ) -> None:
        with self.lock:
            focus_signature = focus_context.signature if focus_context else None
            if self.window_title and (
                self.window_title != window_title
                or self.app_name != app_name
                or self.focus_signature != focus_signature
                or self.injected != injected
                or timestamp - self.last_event_at >= self.idle_seconds
            ):
                self._flush_locked()
            if not self.event_count:
                self.window_title = window_title
                self.app_name = app_name
                self.focus_signature = focus_signature
                self.focus_context = focus_context
                self.injected = injected
                self.first_x = mouse_x
                self.first_y = mouse_y
            self.last_x = mouse_x
            self.last_y = mouse_y
            self.total_delta += mouse_delta
            self.event_count += 1
            self.last_event_at = timestamp

    def flush_if_idle(self) -> None:
        with self.lock:
            if self.event_count and time.time() - self.last_event_at >= self.idle_seconds:
                self._flush_locked()

    def flush(self) -> None:
        with self.lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        if not self.event_count:
            self.window_title = ""
            self.app_name = ""
            self.focus_signature = None
            self.focus_context = None
            self.injected = False
            self.last_event_at = 0.0
            self.first_x = 0
            self.first_y = 0
            self.last_x = 0
            self.last_y = 0
            self.total_delta = 0
            self.event_count = 0
            return

        context_segment = format_focus_context(self.focus_context)
        suppressed, suppression_reason = is_sensitive_context(self.app_name, self.window_title, self.focus_context)
        injected_suffix = " INJECTED" if self.injected else ""
        direction = "down" if self.total_delta < 0 else "up"
        detail_segment = (
            f"events={self.event_count} net_delta={self.total_delta} direction={direction} "
            f"start=({self.first_x},{self.first_y}) end=({self.last_x},{self.last_y})"
        )
        if suppressed:
            line = (
                f"{now_timestamp()} SCROLL_REDACTED{injected_suffix} | {self.app_name} | {self.window_title} | "
                f"{context_segment} | reason={suppression_reason}"
            )
        else:
            line = (
                f"{now_timestamp()} SCROLL{injected_suffix} | {self.app_name} | {self.window_title} | "
                f"{context_segment} | {detail_segment}"
            )
        self.writer.write(line)
        self.window_title = ""
        self.app_name = ""
        self.focus_signature = None
        self.focus_context = None
        self.injected = False
        self.last_event_at = 0.0
        self.first_x = 0
        self.first_y = 0
        self.last_x = 0
        self.last_y = 0
        self.total_delta = 0
        self.event_count = 0


class CaptureLogger:
    def __init__(
        self,
        idle_seconds: float = 2.0,
        debug_uia: bool = False,
        heartbeat_seconds: float = 60.0,
        heartbeat_idle_seconds: float = 45.0,
    ):
        self.idle_seconds = idle_seconds
        self.debug_uia = debug_uia
        self.heartbeat_seconds = heartbeat_seconds
        self.heartbeat_idle_seconds = heartbeat_idle_seconds
        self.writer = LogWriter()
        self.buffer = ManualBurstBuffer(self.writer)
        self.scroll_buffer = ScrollBurstBuffer(self.writer)
        self.event_queue: queue.Queue[InputEvent] = queue.Queue()
        self.stop_event = threading.Event()
        self.keyboard_hook = None
        self.mouse_hook = None
        self.keyboard_callback = None
        self.mouse_callback = None
        self.clipboard_lock = threading.Lock()
        self.activity_lock = threading.Lock()
        self.last_clipboard_text = ""
        self.pending_clipboard: Optional[ClipboardSnapshot] = None
        self.context_provider = UIAutomationContextProvider()
        self.last_debug_signature: Optional[tuple[str, str, tuple[int, ...], str]] = None
        self.last_input_at = time.time()
        self.last_presence_signature: Optional[tuple[str, str, tuple[int, ...], str]] = None
        self.last_presence_at = 0.0
        self.worker = threading.Thread(target=self._worker_loop, daemon=True)
        self.clipboard_worker = threading.Thread(target=self._clipboard_loop, daemon=True)
        self.heartbeat_worker = threading.Thread(target=self._heartbeat_loop, daemon=True)

    def start(self) -> None:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        self.worker.start()
        self.clipboard_worker.start()
        self.heartbeat_worker.start()
        self._run_hooks()

    def stop(self) -> None:
        self.stop_event.set()
        self.buffer.flush()
        self.scroll_buffer.flush()
        if self.keyboard_hook:
            user32.UnhookWindowsHookEx(self.keyboard_hook)
            self.keyboard_hook = None
        if self.mouse_hook:
            user32.UnhookWindowsHookEx(self.mouse_hook)
            self.mouse_hook = None
        user32.PostQuitMessage(0)

    def _run_hooks(self) -> None:
        self.keyboard_callback = LowLevelKeyboardProc(self._keyboard_proc)
        self.keyboard_hook = user32.SetWindowsHookExW(
            WH_KEYBOARD_LL,
            self.keyboard_callback,
            kernel32.GetModuleHandleW(None),
            0,
        )
        if not self.keyboard_hook:
            raise ctypes.WinError(ctypes.get_last_error())

        self.mouse_callback = LowLevelMouseProc(self._mouse_proc)
        self.mouse_hook = user32.SetWindowsHookExW(
            WH_MOUSE_LL,
            self.mouse_callback,
            kernel32.GetModuleHandleW(None),
            0,
        )
        if not self.mouse_hook:
            raise ctypes.WinError(ctypes.get_last_error())

        self.writer.write(f"{now_timestamp()} INFO | logger started | {get_log_path()}")

        msg = MSG()
        while not self.stop_event.is_set():
            result = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if result == 0:
                break
            if result == -1:
                raise ctypes.WinError(ctypes.get_last_error())
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _keyboard_proc(self, n_code: int, w_param: int, l_param: int) -> int:
        if n_code == HC_ACTION and w_param in (WM_KEYDOWN, WM_SYSKEYDOWN):
            kb = ctypes.cast(l_param, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
            timestamp = time.time()
            vk_code = int(kb.vkCode)
            injected = bool(kb.flags & LLKHF_INJECTED)
            self._mark_input_activity(timestamp)

            if (vk_code == VK_V and is_ctrl_down()) or (vk_code == VK_INSERT and is_shift_down()):
                self.event_queue.put(InputEvent("paste", timestamp, vk_code=vk_code, scan_code=kb.scanCode, injected=injected))
            elif vk_code == VK_BACK:
                self.event_queue.put(InputEvent("backspace", timestamp, vk_code=vk_code, scan_code=kb.scanCode, injected=injected))
            else:
                self.event_queue.put(InputEvent("key", timestamp, vk_code=vk_code, scan_code=kb.scanCode, injected=injected))

        return user32.CallNextHookEx(self.keyboard_hook, n_code, w_param, l_param)

    def _mouse_proc(self, n_code: int, w_param: int, l_param: int) -> int:
        if n_code == HC_ACTION and w_param in (WM_LBUTTONDOWN, WM_RBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEWHEEL):
            mouse = ctypes.cast(l_param, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
            timestamp = time.time()
            injected = bool(mouse.flags & LLMHF_INJECTED)
            self._mark_input_activity(timestamp)

            if w_param == WM_MOUSEWHEEL:
                delta = ctypes.c_short((mouse.mouseData >> 16) & 0xFFFF).value
                self.event_queue.put(
                    InputEvent(
                        "scroll",
                        timestamp,
                        injected=injected,
                        mouse_x=int(mouse.pt.x),
                        mouse_y=int(mouse.pt.y),
                        mouse_delta=int(delta),
                    )
                )
            else:
                action = {
                    WM_LBUTTONDOWN: "left_click",
                    WM_RBUTTONDOWN: "right_click",
                    WM_MBUTTONDOWN: "middle_click",
                }[w_param]
                self.event_queue.put(
                    InputEvent(
                        action,
                        timestamp,
                        injected=injected,
                        mouse_x=int(mouse.pt.x),
                        mouse_y=int(mouse.pt.y),
                    )
                )

        return user32.CallNextHookEx(self.mouse_hook, n_code, w_param, l_param)

    def _worker_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                event = self.event_queue.get(timeout=0.25)
            except queue.Empty:
                self.buffer.flush_if_idle(self.idle_seconds)
                self.scroll_buffer.flush_if_idle()
                continue

            try:
                self._handle_event(event)
            finally:
                self.buffer.flush_if_idle(self.idle_seconds)
                self.scroll_buffer.flush_if_idle()

    def _handle_event(self, event: InputEvent) -> None:
        window_title, app_name = get_foreground_context()
        focus_context = self.context_provider.capture(app_name=app_name, window_title=window_title)
        self._emit_debug_uia(app_name, window_title, focus_context, force=event.kind in {"paste", "heartbeat"})

        if event.kind == "paste":
            self.buffer.flush()
            self.scroll_buffer.flush()
            time.sleep(0.05)
            snapshot = self._get_recent_clipboard_snapshot()
            clip_text = snapshot.text if snapshot else read_clipboard_text()
            if not clip_text:
                return
            owner_app = snapshot.owner_app if snapshot else ""
            owner_path = snapshot.owner_path if snapshot else ""
            if not owner_app and not owner_path:
                owner_app, owner_path = get_clipboard_owner_process()
            source, source_app = infer_paste_source(owner_app, owner_path)
            injected_label = " injected" if event.injected else ""
            context_segment = format_focus_context(focus_context)
            suppressed, suppression_reason = is_sensitive_context(app_name, window_title, focus_context)
            if not suppressed and is_sensitive_clipboard_source(owner_app, owner_path):
                suppressed = True
                suppression_reason = "sensitive_clipboard_source"
            safe_text, redaction_reason = redact_sensitive_text(clip_text)
            if suppressed:
                line = (
                    f"{now_timestamp()} PASTE_REDACTED{injected_label.upper()} | {app_name} | {window_title} | "
                    f"{context_segment} | {source}/{source_app or 'unknown'} | reason={suppression_reason}"
                )
            elif redaction_reason:
                line = (
                    f"{now_timestamp()} PASTE_REDACTED{injected_label.upper()} | {app_name} | {window_title} | "
                    f"{context_segment} | {source}/{source_app or 'unknown'} | "
                    f"reason={redaction_reason} | {len(clip_text)} chars | {preview_text(safe_text)}"
                )
            else:
                line = (
                    f"{now_timestamp()} PASTE{injected_label.upper()} | {app_name} | {window_title} | "
                    f"{context_segment} | {source}/{source_app or 'unknown'} | "
                    f"{len(clip_text)} chars | {preview_text(safe_text)}"
                )
            self.writer.write(line)
            return

        if event.kind == "backspace":
            self.scroll_buffer.flush()
            self.buffer.backspace(window_title, app_name, focus_context, event.timestamp)
            return

        if event.kind in {"left_click", "right_click", "middle_click"}:
            self.buffer.flush()
            self.scroll_buffer.flush()
            self._write_pointer_activity(
                label="CLICK",
                app_name=app_name,
                window_title=window_title,
                focus_context=focus_context,
                detail_segment=f"button={event.kind.replace('_click', '')} x={event.mouse_x} y={event.mouse_y}",
                injected=event.injected,
            )
            return

        if event.kind == "scroll":
            self.buffer.flush()
            self.scroll_buffer.append(
                window_title=window_title,
                app_name=app_name,
                focus_context=focus_context,
                timestamp=event.timestamp,
                mouse_x=event.mouse_x,
                mouse_y=event.mouse_y,
                mouse_delta=event.mouse_delta,
                injected=event.injected,
            )
            return

        if event.kind == "heartbeat":
            self.buffer.flush()
            self.scroll_buffer.flush()
            self._record_presence(app_name, window_title, focus_context, event.timestamp)
            return

        text = vk_to_text(event.vk_code, event.scan_code)
        if text:
            self.scroll_buffer.flush()
            self.buffer.append(text, window_title, app_name, focus_context, event.timestamp)

    def _mark_input_activity(self, timestamp: float) -> None:
        with self.activity_lock:
            self.last_input_at = timestamp

    def _heartbeat_loop(self) -> None:
        while not self.stop_event.is_set():
            time.sleep(max(1.0, self.heartbeat_seconds))
            now = time.time()
            with self.activity_lock:
                last_input_at = self.last_input_at
            if now - last_input_at < self.heartbeat_idle_seconds:
                continue
            self.event_queue.put(InputEvent("heartbeat", now))

    def _write_pointer_activity(
        self,
        label: str,
        app_name: str,
        window_title: str,
        focus_context: Optional[FocusContext],
        detail_segment: str,
        injected: bool = False,
    ) -> None:
        injected_suffix = " INJECTED" if injected else ""
        context_segment = format_focus_context(focus_context)
        suppressed, suppression_reason = is_sensitive_context(app_name, window_title, focus_context)
        if suppressed:
            line = (
                f"{now_timestamp()} {label}_REDACTED{injected_suffix} | {app_name} | {window_title} | "
                f"{context_segment} | reason={suppression_reason}"
            )
        else:
            line = (
                f"{now_timestamp()} {label}{injected_suffix} | {app_name} | {window_title} | "
                f"{context_segment} | {detail_segment}"
            )
        self.writer.write(line)

    def _record_presence(
        self,
        app_name: str,
        window_title: str,
        focus_context: Optional[FocusContext],
        timestamp: float,
    ) -> None:
        signature = focus_context.signature if focus_context else (app_name, window_title, (), "")
        with self.activity_lock:
            last_input_at = self.last_input_at
            if (
                self.last_presence_signature == signature
                and timestamp - self.last_presence_at < self.heartbeat_seconds
            ):
                return
            self.last_presence_signature = signature
            self.last_presence_at = timestamp

        idle_seconds = max(0, int(timestamp - last_input_at))
        context_segment = format_focus_context(focus_context)
        suppressed, suppression_reason = is_sensitive_context(app_name, window_title, focus_context)
        if suppressed:
            line = (
                f"{now_timestamp()} PRESENCE_REDACTED | {app_name} | {window_title} | "
                f"{context_segment} | reason={suppression_reason}"
            )
        else:
            line = (
                f"{now_timestamp()} PRESENCE | {app_name} | {window_title} | "
                f"{context_segment} | idle={idle_seconds}s"
            )
        self.writer.write(line)

    def _emit_debug_uia(
        self,
        app_name: str,
        window_title: str,
        focus_context: Optional[FocusContext],
        force: bool = False,
    ) -> None:
        if not self.debug_uia:
            return

        current_signature = focus_context.signature if focus_context else (app_name, window_title, (), "")
        if not force and current_signature == self.last_debug_signature:
            return

        snapshot = self.context_provider.capture_debug_snapshot(
            app_name=app_name,
            window_title=window_title,
            force=force,
        )
        if not snapshot:
            return

        self.last_debug_signature = current_signature
        for line in snapshot.lines:
            self.writer.write(f"{now_timestamp()} UIA | {app_name} | {window_title} | {line}")

    def _clipboard_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                text = read_clipboard_text()
                if text and text != self.last_clipboard_text:
                    owner_app, owner_path = get_clipboard_owner_process()
                    snapshot = ClipboardSnapshot(
                        text=text,
                        owner_app=owner_app,
                        owner_path=owner_path,
                        captured_at=time.time(),
                    )
                    self._record_clipboard_snapshot(snapshot)
            except Exception:
                pass
            time.sleep(0.25)

    def _record_clipboard_snapshot(self, snapshot: ClipboardSnapshot) -> None:
        with self.clipboard_lock:
            self.pending_clipboard = snapshot
            self.last_clipboard_text = snapshot.text

    def _get_recent_clipboard_snapshot(self, max_age_seconds: float = 5.0) -> Optional[ClipboardSnapshot]:
        with self.clipboard_lock:
            snapshot = self.pending_clipboard
        if not snapshot:
            return None
        if time.time() - snapshot.captured_at > max_age_seconds:
            return None
        return snapshot


_APP: Optional[CaptureLogger] = None


def cleanup() -> None:
    global _APP
    if _APP is not None:
        _APP.stop()
        _APP = None


def signal_handler(signum, frame) -> None:
    cleanup()
    raise SystemExit(0)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Capture typed text, paste events, and UI activity.")
    parser.add_argument("--idle-seconds", type=float, default=2.0, help="Flush manual typing after this idle period")
    parser.add_argument("--heartbeat-seconds", type=float, default=60.0, help="How often to sample idle foreground-window presence")
    parser.add_argument("--heartbeat-idle-seconds", type=float, default=45.0, help="Minimum inactivity before logging presence heartbeats")
    parser.add_argument("--debug-uia", action="store_true", help="Emit focused-control UI Automation neighborhood debug lines")
    parser.add_argument(
        "--heuristics-config",
        type=Path,
        default=Path(__file__).parent / "heuristics.json",
        help="Path to heuristics JSON file. Missing file falls back to built-in defaults.",
    )
    return parser.parse_args()


def main() -> None:
    global _APP
    if sys.platform != "win32":
        raise SystemExit("keystroke-logger only runs on Windows")

    args = parse_args()
    loaded_config = configure_heuristics(args.heuristics_config)
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    atexit.register(cleanup)

    _APP = CaptureLogger(
        idle_seconds=args.idle_seconds,
        debug_uia=args.debug_uia,
        heartbeat_seconds=args.heartbeat_seconds,
        heartbeat_idle_seconds=args.heartbeat_idle_seconds,
    )
    if loaded_config:
        _APP.writer.write(f"{now_timestamp()} INFO | heuristics config loaded | {loaded_config}")
    _APP.start()


if __name__ == "__main__":
    main()
