"""Offline contract checks for the private schema-42 AI archive gate."""
import gzip
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "observability/scripts/archive-ai-data.py"
SPEC = importlib.util.spec_from_file_location("archive_ai_data", SCRIPT)
archive = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = archive
SPEC.loader.exec_module(archive)


class ArchiveAiDataTest(unittest.TestCase):
    def setUp(self):
        archive.COMPOSE_ARGS = ["docker", "compose"]
        archive.COMPOSE_PROJECT = "flare"

    def test_incident_ids_are_validated_before_becoming_sql_literals(self):
        self.assertEqual(archive.escaped_ids(["case-1", "case_2"]), "'case-1','case_2'")
        for value in ("case' OR 1=1", "x" * 65, "case id"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "UNEXPECTED_INCIDENT_ID_FORMAT"):
                archive.escaped_ids([value])

    def test_dump_where_clause_is_one_shell_quoted_argument(self):
        command = archive.dump_command("siem_incidents", "`id` IN ('case-1', 'case-2')")[-1]
        self.assertIn("--where=", command)
        self.assertIn("$MYSQL_DATABASE", command)
        self.assertIn("siem_incidents", command)
        self.assertIn("case-1", command)
        self.assertIn("case-2", command)

    def test_archive_requires_application_and_all_legacy_ai_writers_stopped(self):
        results = [
            type("Result", (), {"stdout": b""})(),
            type("Result", (), {"stdout": b""})(),
            type("Result", (), {"stdout": b"container-id\n"})(),
        ]
        with patch.object(archive, "run", side_effect=results) as run:
            with self.assertRaisesRegex(RuntimeError, "STOP_APPLICATION_AND_AI_WORKERS_BEFORE_ARCHIVE"):
                archive.ensure_writers_stopped()
        self.assertEqual(run.call_count, 3)
        self.assertTrue(any(argument.endswith("=postlogin-worker") for argument in run.call_args.args[0]))

    def test_archive_is_private_checksum_bound_and_records_counts(self):
        counts = {"ai_incident_count": 1, **{table: 2 for table in archive.AI_TABLES}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch.object(archive, "ARCHIVE_ROOT", root),
                  patch.object(archive, "ensure_private_directory"),
                  patch.object(archive, "ensure_writers_stopped"),
                  patch.object(archive, "row_counts", return_value=(counts, "1=1")),
                  patch.object(archive, "incident_ids", return_value=["case-1"]),
                  patch.object(archive, "stream_dump", side_effect=lambda _command, output: output.write(b"INSERT;\n")),
                  patch.object(archive, "export_model_volume", return_value=None),
                  patch.object(archive, "export_runtime_data", return_value=None),
                  patch.object(archive.sys, "argv", [str(SCRIPT)]),
                  patch.object(archive, "create_receipt") as receipt):
                archive.main()
                files = list(root.iterdir())
                sql_file = next(path for path in files if path.name.endswith(".sql.gz"))
                manifest_file = next(path for path in files if path.name.endswith(".manifest.json"))
                manifest = json.loads(manifest_file.read_text())
                self.assertEqual(sql_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(manifest["row_counts"], counts)
                self.assertEqual(len(manifest["archive_sha256"]), 64)
                self.assertEqual(manifest["database_archive_sha256"], archive.sha256_file(sql_file))
                self.assertEqual(gzip.decompress(sql_file.read_bytes()).count(b"INSERT;"), len(archive.AI_TABLES) + len(archive.INCIDENT_TABLES))
                receipt.assert_called_once()
                self.assertEqual(receipt.call_args.args[3]["ai_incident_count"], counts["ai_incident_count"])
                self.assertIn("model_volume_archive_sha256", receipt.call_args.args[3])


if __name__ == "__main__":
    unittest.main()
