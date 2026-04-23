import json
import tempfile
import unittest
from unittest import mock

import logger
from logger import (
    ClipboardSnapshot,
    CaptureLogger,
    FocusContext,
    FocusDebugSnapshot,
    InputEvent,
    LogWriter,
    ManualBurstBuffer,
    ScrollBurstBuffer,
    UIAutomationContextProvider,
    _contains_terminal_secret_prompt,
    _extract_terminal_context,
    _extract_terminal_metadata,
    _is_terminal_like,
    _select_focus_text_candidates,
    configure_heuristics,
    format_focus_context,
    infer_paste_source,
    is_sensitive_clipboard_source,
    is_sensitive_context,
    load_heuristics_config,
    preview_text,
    redact_sensitive_text,
)


class RecordingWriter(LogWriter):
    def __init__(self) -> None:
        super().__init__()
        self.lines = []

    def write(self, line: str) -> None:
        self.lines.append(line)


class LoggerTests(unittest.TestCase):
    def test_infer_paste_source_flags_wispr(self):
        source, source_app = infer_paste_source("WisprFlow", r"C:\Program Files\WisprFlow\wispr.exe")
        self.assertEqual(source, "voice")
        self.assertEqual(source_app, "WisprFlow")

    def test_infer_paste_source_defaults_to_clipboard(self):
        source, source_app = infer_paste_source("Code", r"C:\Program Files\Microsoft VS Code\Code.exe")
        self.assertEqual(source, "clipboard")
        self.assertEqual(source_app, "Code")

    def test_preview_text_collapses_newlines(self):
        self.assertEqual(preview_text("hello\r\nworld"), "hello  world")

    def test_format_focus_context_includes_normalized_fields(self):
        context = FocusContext(
            app_name="Codex",
            window_title="Codex",
            top_level_name="Codex",
            control_type="edit",
            control_name='Message "Logger thread"',
            control_value="Draft reply text",
            nearby_text="Assistant message preview",
            class_name="",
            is_password=False,
            ancestor_path=("group:Composer", "window:Codex"),
            runtime_id=(1, 2, 3),
        )

        formatted = format_focus_context(context)

        self.assertIn("focus=edit", formatted)
        self.assertIn('name="Message \\"Logger thread\\""', formatted)
        self.assertIn('value="Draft reply text"', formatted)
        self.assertIn('nearby="Assistant message preview"', formatted)
        self.assertIn('ancestors="group:Composer > window:Codex"', formatted)
        self.assertIn('top="Codex"', formatted)

    def test_record_clipboard_snapshot_updates_pending_snapshot(self):
        app = CaptureLogger()
        snapshot = ClipboardSnapshot(
            text="Hello there!",
            owner_app="Wispr Flow Helper",
            owner_path=r"C:\Program Files\Wispr\wispr.exe",
            captured_at=100.0,
        )

        app._record_clipboard_snapshot(snapshot)
        self.assertIs(app.pending_clipboard, snapshot)
        self.assertEqual(app.last_clipboard_text, "Hello there!")

    def test_write_pointer_activity_logs_click_with_focus_context(self):
        app = CaptureLogger()
        app.writer = RecordingWriter()
        focus = FocusContext(
            app_name="msedge",
            window_title="Pull Request 123",
            top_level_name="Pull Request 123",
            control_type="document",
            control_name="Files changed",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=("document:Pull Request 123",),
            runtime_id=(1, 2, 3),
        )

        app._write_pointer_activity(
            label="CLICK",
            app_name="msedge",
            window_title="Pull Request 123",
            focus_context=focus,
            detail_segment="button=left x=100 y=200",
            injected=False,
        )

        self.assertEqual(len(app.writer.lines), 1)
        self.assertIn("CLICK | msedge | Pull Request 123 |", app.writer.lines[0])
        self.assertIn('focus=document name="Files changed"', app.writer.lines[0])
        self.assertIn("button=left x=100 y=200", app.writer.lines[0])

    def test_record_presence_logs_idle_window(self):
        app = CaptureLogger(heartbeat_seconds=60.0, heartbeat_idle_seconds=45.0)
        app.writer = RecordingWriter()
        app.last_input_at = 100.0
        focus = FocusContext(
            app_name="Teams",
            window_title="Weekly Sync",
            top_level_name="Weekly Sync",
            control_type="document",
            control_name="Meeting stage",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(9,),
        )

        app._record_presence("Teams", "Weekly Sync", focus, 160.0)

        self.assertEqual(len(app.writer.lines), 1)
        self.assertIn("PRESENCE | Teams | Weekly Sync |", app.writer.lines[0])
        self.assertIn("idle=60s", app.writer.lines[0])

    def test_handle_event_logs_scroll_activity(self):
        app = CaptureLogger()
        app.writer = RecordingWriter()
        app.scroll_buffer = ScrollBurstBuffer(app.writer)
        focus = FocusContext(
            app_name="msedge",
            window_title="Pull Request 456",
            top_level_name="Pull Request 456",
            control_type="document",
            control_name="Conversation",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(4, 5, 6),
        )
        app.context_provider = mock.Mock()
        app.context_provider.capture.return_value = focus
        with mock.patch.object(logger, "get_foreground_context", return_value=("Pull Request 456", "msedge")):
            app._handle_event(InputEvent("scroll", 200.0, mouse_x=10, mouse_y=20, mouse_delta=120))
        app.scroll_buffer.flush()

        self.assertEqual(len(app.writer.lines), 1)
        self.assertIn("SCROLL | msedge | Pull Request 456 |", app.writer.lines[0])
        self.assertIn("events=1 net_delta=120", app.writer.lines[0])
        self.assertIn("start=(10,20) end=(10,20)", app.writer.lines[0])

    def test_scroll_burst_buffer_combines_multiple_scrolls(self):
        writer = RecordingWriter()
        buffer = ScrollBurstBuffer(writer, idle_seconds=1.0)
        focus = FocusContext(
            app_name="msedge",
            window_title="Pull Request 789",
            top_level_name="Pull Request 789",
            control_type="document",
            control_name="Conversation",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(7, 8, 9),
        )

        buffer.append("Pull Request 789", "msedge", focus, 100.0, 10, 20, 120)
        buffer.append("Pull Request 789", "msedge", focus, 100.2, 10, 60, 120)
        buffer.append("Pull Request 789", "msedge", focus, 100.4, 12, 100, -120)
        buffer.flush()

        self.assertEqual(len(writer.lines), 1)
        self.assertIn("SCROLL | msedge | Pull Request 789 |", writer.lines[0])
        self.assertIn("events=3 net_delta=120 direction=up", writer.lines[0])
        self.assertIn("start=(10,20) end=(12,100)", writer.lines[0])

    def test_click_flushes_existing_scroll_burst(self):
        app = CaptureLogger()
        app.writer = RecordingWriter()
        app.scroll_buffer = ScrollBurstBuffer(app.writer)
        focus = FocusContext(
            app_name="msedge",
            window_title="Pull Request 123",
            top_level_name="Pull Request 123",
            control_type="document",
            control_name="Conversation",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(4, 5, 6),
        )
        app.context_provider = mock.Mock()
        app.context_provider.capture.return_value = focus

        with mock.patch.object(logger, "get_foreground_context", return_value=("Pull Request 123", "msedge")):
            app._handle_event(InputEvent("scroll", 200.0, mouse_x=10, mouse_y=20, mouse_delta=120))
            app._handle_event(InputEvent("left_click", 200.3, mouse_x=30, mouse_y=40))

        self.assertEqual(len(app.writer.lines), 2)
        self.assertIn("SCROLL | msedge | Pull Request 123 |", app.writer.lines[0])
        self.assertIn("CLICK | msedge | Pull Request 123 |", app.writer.lines[1])

    def test_manual_burst_buffer_flushes_when_focus_changes(self):
        writer = RecordingWriter()
        buffer = ManualBurstBuffer(writer)
        focus_a = FocusContext(
            app_name="Codex",
            window_title="Codex",
            top_level_name="Codex",
            control_type="edit",
            control_name="Message",
            control_value="hello",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(1,),
        )
        focus_b = FocusContext(
            app_name="Codex",
            window_title="Codex",
            top_level_name="Codex",
            control_type="edit",
            control_name="Search",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(2,),
        )

        buffer.append("h", "Codex", "Codex", focus_a, 1.0)
        buffer.append("i", "Codex", "Codex", focus_a, 1.1)
        buffer.append("!", "Codex", "Codex", focus_b, 1.2)
        buffer.flush()

        self.assertEqual(len(writer.lines), 2)
        self.assertIn('name="Message"', writer.lines[0])
        self.assertIn("2 chars | hi", writer.lines[0])
        self.assertIn('name="Search"', writer.lines[1])
        self.assertIn("1 chars | !", writer.lines[1])

    def test_uia_initializer_is_cached_per_thread(self):
        created = []

        class FakeAuto:
            @staticmethod
            def UIAutomationInitializerInThread():
                created.append("init")
                return object()

        provider = UIAutomationContextProvider()
        with mock.patch.object(logger, "auto", FakeAuto):
            self.assertTrue(provider._ensure_thread_initialized())
            self.assertTrue(provider._ensure_thread_initialized())

        self.assertEqual(created, ["init"])

    def test_emit_debug_uia_logs_once_per_focus_signature(self):
        app = CaptureLogger(debug_uia=True)
        app.writer = RecordingWriter()
        app.context_provider = mock.Mock()
        app.context_provider.capture_debug_snapshot.return_value = FocusDebugSnapshot(
            signature=("Codex", "Codex", (1,), "Message"),
            lines=("focus | edit name=\"Message\"", "ancestor[1] | group"),
        )
        focus = FocusContext(
            app_name="Codex",
            window_title="Codex",
            top_level_name="Codex",
            control_type="edit",
            control_name="Message",
            control_value="draft",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(1,),
        )

        app._emit_debug_uia("Codex", "Codex", focus, force=False)
        app._emit_debug_uia("Codex", "Codex", focus, force=False)

        self.assertEqual(len(app.writer.lines), 2)
        self.assertEqual(app.context_provider.capture_debug_snapshot.call_count, 1)

    def test_emit_debug_uia_force_bypasses_signature_guard(self):
        app = CaptureLogger(debug_uia=True)
        app.writer = RecordingWriter()
        app.context_provider = mock.Mock()
        app.context_provider.capture_debug_snapshot.return_value = FocusDebugSnapshot(
            signature=("Codex", "Codex", (1,), "Message"),
            lines=("focus | edit name=\"Message\"",),
        )
        focus = FocusContext(
            app_name="Codex",
            window_title="Codex",
            top_level_name="Codex",
            control_type="edit",
            control_name="Message",
            control_value="draft",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(1,),
        )

        app._emit_debug_uia("Codex", "Codex", focus, force=False)
        app._emit_debug_uia("Codex", "Codex", focus, force=True)

        self.assertEqual(len(app.writer.lines), 2)
        self.assertEqual(app.context_provider.capture_debug_snapshot.call_count, 2)

    def test_select_focus_text_candidates_prefers_meaningful_descendant_text(self):
        class FakeControl:
            def __init__(self, control_type, name="", value="", class_name="", children=None, runtime_id=()):
                self.ControlTypeName = control_type
                self.Name = name
                self.ClassName = class_name
                self.AutomationId = ""
                self._value = value
                self._children = children or []
                self._runtime_id = runtime_id
                self._next = None
                for index, child in enumerate(self._children[:-1]):
                    child._next = self._children[index + 1]

            def GetRuntimeId(self):
                return self._runtime_id

            def GetFirstChildControl(self):
                return self._children[0] if self._children else None

            def GetNextSiblingControl(self):
                return self._next

            def GetValuePattern(self):
                if not self._value:
                    raise RuntimeError("no value")
                return type("ValuePattern", (), {"Value": self._value})()

            def GetLegacyIAccessiblePattern(self):
                if not self._value:
                    raise RuntimeError("no legacy value")
                return type("LegacyPattern", (), {"Value": self._value})()

            def GetTextPattern(self):
                raise RuntimeError("no text pattern")

        placeholder = FakeControl("GroupControl", class_name="placeholder", runtime_id=(2,))
        draft = FakeControl("TextControl", name="Draft question", value="Draft question", runtime_id=(3,))
        nearby = FakeControl("TextControl", name="Previous answer preview", value="Previous answer preview", runtime_id=(4,))
        focus = FakeControl(
            "GroupControl",
            class_name="ProseMirror ProseMirror-focused",
            children=[placeholder, draft, nearby],
            runtime_id=(1,),
        )

        primary, nearby_text = _select_focus_text_candidates(focus)

        self.assertEqual(primary, "Draft question")
        self.assertEqual(nearby_text, "Previous answer preview")

    def test_terminal_detection_matches_windows_terminal(self):
        self.assertTrue(
            _is_terminal_like(
                app_name="WindowsTerminal",
                window_title="Ubuntu",
                control_type="text",
                class_name="TermControl",
                top_level_name="Ubuntu",
            )
        )

    def test_extract_terminal_context_prefers_prompt_and_recent_output(self):
        visible_text = """
        Hermes summary: updated parser.py and logger.py
        Tests: 22 passed
        Next: verify terminal context capture
        marks@Gamebook:/mnt/c/git/keystroke-logger$
        """

        current_line, nearby_text = _extract_terminal_context(visible_text)

        self.assertEqual(current_line, "marks@Gamebook:/mnt/c/git/keystroke-logger$")
        self.assertIn("Hermes summary: updated parser.py and logger.py", nearby_text)
        self.assertIn("Tests: 22 passed", nearby_text)

    def test_extract_terminal_metadata_reads_posix_cwd(self):
        shell, cwd = _extract_terminal_metadata("marks@Gamebook:/mnt/c/git/keystroke-logger$")

        self.assertEqual(shell, "posix_shell")
        self.assertEqual(cwd, "/mnt/c/git/keystroke-logger")

    def test_extract_terminal_metadata_reads_powershell_cwd(self):
        shell, cwd = _extract_terminal_metadata(r"PS C:\git\keystroke-parser>")

        self.assertEqual(shell, "powershell")
        self.assertEqual(cwd, r"C:\git\keystroke-parser")

    def test_extract_terminal_context_without_prompt_uses_latest_line(self):
        visible_text = """
        running tests...
        all green
        openclaw agent finished successfully
        """

        current_line, nearby_text = _extract_terminal_context(visible_text)

        self.assertEqual(current_line, "openclaw agent finished successfully")
        self.assertIn("running tests...", nearby_text)

    def test_contains_terminal_secret_prompt_detects_sudo_password(self):
        self.assertTrue(_contains_terminal_secret_prompt("[sudo] password for marks:"))

    def test_manual_burst_buffer_redacts_hidden_terminal_input(self):
        writer = RecordingWriter()
        buffer = ManualBurstBuffer(writer)
        focus = FocusContext(
            app_name="WindowsTerminal",
            window_title="Ubuntu",
            top_level_name="Ubuntu",
            control_type="text",
            control_name="Ubuntu",
            control_value="-bash: /home/marks/.openclaw/completions/openclaw.bash: No such file or directory",
            nearby_text="",
            class_name="TermControl",
            is_password=False,
            ancestor_path=("pane:DesktopWindowXamlSource", "window:Ubuntu"),
            runtime_id=(1,),
        )

        buffer.append("games", "Ubuntu", "WindowsTerminal", focus, 1.0)
        buffer.flush()

        self.assertEqual(len(writer.lines), 1)
        self.assertIn("TYPE_REDACTED", writer.lines[0])
        self.assertIn("reason=terminal_hidden_input", writer.lines[0])

    def test_sensitive_context_detects_password_field(self):
        context = FocusContext(
            app_name="Chrome",
            window_title="Sign in",
            top_level_name="Sign in",
            control_type="edit",
            control_name="Password",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=True,
            ancestor_path=(),
            runtime_id=(1,),
        )

        suppressed, reason = is_sensitive_context("Chrome", "Sign in", context)

        self.assertTrue(suppressed)
        self.assertEqual(reason, "password_field")

    def test_redact_sensitive_text_matches_private_key(self):
        redacted, reason = redact_sensitive_text("-----BEGIN PRIVATE KEY-----\nabc")
        self.assertEqual(redacted, "[REDACTED_SECRET]")
        self.assertEqual(reason, "private_key_block")

    def test_redact_sensitive_text_matches_connection_string(self):
        redacted, reason = redact_sensitive_text("postgres://user:supersecret@example.com/db")
        self.assertEqual(redacted, "[REDACTED_SECRET]")
        self.assertEqual(reason, "postgres_connection_string")

    def test_sensitive_clipboard_source_detects_password_manager(self):
        self.assertTrue(is_sensitive_clipboard_source("1Password", r"C:\Program Files\1Password\app.exe"))

    def test_load_heuristics_config_reads_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = logger.Path(tmpdir) / "heuristics.json"
            config_path.write_text(json.dumps({"sensitive_app_hints": ["custom vault"]}), encoding="utf-8")
            loaded = load_heuristics_config(config_path)
        self.assertEqual(loaded["sensitive_app_hints"], ["custom vault"])

    def test_configure_heuristics_merges_custom_entries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = logger.Path(tmpdir) / "heuristics.json"
            config_path.write_text(
                json.dumps(
                    {
                        "sensitive_app_hints": ["custom vault"],
                        "secret_patterns": [{"name": "custom_token", "pattern": "ctok_[A-Za-z0-9]{8,}"}],
                    }
                ),
                encoding="utf-8",
            )
            configure_heuristics(config_path)

            suppressed, reason = is_sensitive_context("custom vault", "Editor", None)
            redacted, redaction_reason = redact_sensitive_text("ctok_ABCDEF1234")

            configure_heuristics(None)

        self.assertTrue(suppressed)
        self.assertEqual(reason, "sensitive_app")
        self.assertEqual(redacted, "[REDACTED_SECRET]")
        self.assertEqual(redaction_reason, "custom_token")

    def test_manual_burst_buffer_redacts_secret_payload(self):
        writer = RecordingWriter()
        buffer = ManualBurstBuffer(writer)
        focus = FocusContext(
            app_name="Code",
            window_title="secrets.env - VS Code",
            top_level_name="VS Code",
            control_type="edit",
            control_name="Editor",
            control_value="",
            nearby_text="",
            class_name="",
            is_password=False,
            ancestor_path=(),
            runtime_id=(1,),
        )

        buffer.append("OPENAI_API_KEY=sk-1234567890abcdefghijklmnop", "secrets.env - VS Code", "Code", focus, 1.0)
        buffer.flush()

        self.assertEqual(len(writer.lines), 1)
        self.assertIn("TYPE_REDACTED", writer.lines[0])
        self.assertRegex(writer.lines[0], r"reason=(password_assignment|openai_key)")
        self.assertIn("[REDACTED_SECRET]", writer.lines[0])

    def test_format_focus_context_includes_terminal_metadata(self):
        context = FocusContext(
            app_name="WindowsTerminal",
            window_title="Ubuntu",
            top_level_name="Ubuntu",
            control_type="text",
            control_name="Ubuntu",
            control_value="marks@Gamebook:/mnt/c/git/keystroke-logger$",
            nearby_text="Hermes summary: updated parser.py",
            class_name="TermControl",
            is_password=False,
            ancestor_path=("pane:DesktopWindowXamlSource", "window:Ubuntu"),
            runtime_id=(1,),
            terminal_shell="posix_shell",
            terminal_cwd="/mnt/c/git/keystroke-logger",
        )

        formatted = format_focus_context(context)

        self.assertIn('shell="posix_shell"', formatted)
        self.assertIn('cwd="/mnt/c/git/keystroke-logger"', formatted)


if __name__ == "__main__":
    unittest.main()
