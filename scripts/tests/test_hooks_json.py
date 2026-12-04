import json
import re
import unittest

from hook_support import HOOKS

SCRIPT_RE = re.compile(r'^python3 "\$\{CLAUDE_PLUGIN_ROOT\}/hooks/([a-z_]+\.py)"$')


class HooksJsonTest(unittest.TestCase):
    """hooks/hooks.json registers each hook for the tools the spec names (spec section 7)."""

    def setUp(self):
        self.config = json.loads((HOOKS / "hooks.json").read_text(encoding="utf-8"))["hooks"]

    def registered(self, event_name):
        """Return {script: set of tool names} for one hook event."""
        result = {}
        for entry in self.config.get(event_name, []):
            tools = set(entry["matcher"].split("|")) if "matcher" in entry else {"*"}
            for hook in entry["hooks"]:
                self.assertEqual(hook["type"], "command")
                self.assertLessEqual(hook.get("timeout", 60), 10)
                match = SCRIPT_RE.match(hook["command"])
                self.assertIsNotNone(match, hook["command"])
                result.setdefault(match.group(1), set()).update(tools)
        return result

    def test_pre_tool_use_matchers(self):
        self.assertEqual(self.registered("PreToolUse"), {
            "guard_dangerous_commands.py": {"Bash"},
            "protect_secret_files.py": {"Read", "Edit", "Write", "MultiEdit", "Grep", "NotebookEdit"},
            "secret_scan_on_write.py": {"Write", "Edit", "MultiEdit", "NotebookEdit"},
        })

    def test_session_start(self):
        self.assertEqual(self.registered("SessionStart"), {"session_context.py": {"*"}})

    def test_only_known_events(self):
        self.assertEqual(set(self.config), {"PreToolUse", "SessionStart"})

    def test_every_hook_script_compiles(self):
        for script in sorted(HOOKS.glob("*.py")):
            with self.subTest(script=script.name):
                compile(script.read_text(encoding="utf-8"), str(script), "exec")


if __name__ == "__main__":
    unittest.main()
