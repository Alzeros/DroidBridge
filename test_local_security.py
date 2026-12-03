import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import droidbridge


class LocalConfigTests(unittest.TestCase):
    def test_migrates_legacy_config_and_external_rules_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            previous_rules = root / "old-rules.yaml"
            previous_rules.write_bytes(b"rules:\n  - MATCH,PROXY\n")
            legacy_config = project / "config.json"
            legacy_config.write_text(json.dumps({
                "proxy": {"rules_file": str(previous_rules), "listen_port": 23456},
                "apps": [{"id": "existing", "exe": "existing.exe"}],
            }), encoding="utf-8")
            config_path = root / "user-data" / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                cfg = droidbridge.initialize_config_storage()
                active_rules = droidbridge.rules_path(cfg)
                self.assertEqual(active_rules, config_path.parent / "rules.yaml")
                self.assertEqual(active_rules.read_bytes(), previous_rules.read_bytes())
                self.assertEqual(cfg["proxy"]["listen_port"], 23456)
                self.assertEqual(cfg["apps"][0]["id"], "existing")

                active_rules.write_bytes(b"rules:\n  - MATCH,DIRECT\n")
                legacy_config.write_text("{}", encoding="utf-8")
                cfg = droidbridge.initialize_config_storage()
                self.assertEqual(cfg["apps"][0]["id"], "existing")
                self.assertIn(b"MATCH,DIRECT", active_rules.read_bytes())

    def test_rules_path_must_stay_in_user_data_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            with patch.object(droidbridge, "CONFIG_PATH", path):
                cfg = {"proxy": {"rules_file": "../other.yaml"}}
                with self.assertRaisesRegex(ValueError, "用户数据目录"):
                    droidbridge.rules_path(cfg)

    def test_missing_custom_rule_source_keeps_migration_retryable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            (project / "config.json").write_text(json.dumps({
                "proxy": {"rules_file": "custom.yaml"},
            }), encoding="utf-8")
            config_path = root / "user-data" / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                with self.assertRaisesRegex(OSError, "custom.yaml"):
                    droidbridge.initialize_config_storage()
                self.assertFalse(config_path.exists())
                (project / "custom.yaml").write_text("rules:\n  - MATCH,DIRECT\n", encoding="utf-8")
                cfg = droidbridge.initialize_config_storage()
                self.assertIn("MATCH,DIRECT", droidbridge.rules_path(cfg).read_text(encoding="utf-8"))

    def test_migration_preserves_both_files_on_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            (project / "config.json").write_text("{}", encoding="utf-8")
            legacy_rules = project / "rules.yaml"
            legacy_rules.write_bytes(b"rules:\n  - MATCH,PROXY\n")
            user_data = root / "user-data"
            user_data.mkdir()
            active_rules = user_data / "rules.yaml"
            active_rules.write_bytes(b"rules:\n  - MATCH,DIRECT\n")
            config_path = user_data / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                with self.assertRaisesRegex(OSError, "内容不同"):
                    droidbridge.initialize_config_storage()
            self.assertFalse(config_path.exists())
            self.assertIn(b"MATCH,PROXY", legacy_rules.read_bytes())
            self.assertIn(b"MATCH,DIRECT", active_rules.read_bytes())
