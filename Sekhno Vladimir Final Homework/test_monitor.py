"""Проверки учебного сценария без внешних запросов и ключей."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests

from main import ROOT, analyze, notify, risk_level, risk_score
from sources import query_vt, read_log, read_samples


class MonitorTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / "config.example.json"
        self.config = json.loads(path.read_text(encoding="utf-8"))
        self.log = ROOT / self.config["log"]
        self.samples = ROOT / self.config["samples"]
        self.files = read_log(self.log)
        self.results = read_samples(self.samples)

    def test_score(self):
        self.assertEqual(risk_score(4, 3), 66)
        self.assertEqual(risk_score(1, 0), 0)
        self.assertEqual(risk_score(70, 99), 100)

    def test_boundaries(self):
        scores = [24, 25, 54, 55, 79, 80]
        levels = [risk_level(s, self.config["thresholds"]) for s in scores]
        self.assertEqual(levels, [
            "Низкий", "Средний", "Средний", "Высокий",
            "Высокий", "Критический",
        ])

    def test_unique_hosts(self):
        files = {f["filename"]: f for f in self.files.values()}
        self.assertEqual(files["logo.png"]["transfers"], 2)
        self.assertEqual(files["logo.png"]["hosts"], 1)

    def test_join_by_hash(self):
        rows = analyze(self.files, self.results, self.config)
        self.assertEqual([r["risk_score"] for r in rows],
                         [100, 66, 40, 34, 12])
        self.assertEqual(rows[1]["filename"], "sample.bin")
        self.assertEqual(rows[1]["malicious"], 3)
        self.assertNotIn("logo.png", [r["filename"] for r in rows])

    def test_without_api(self):
        rows = analyze(self.files, {}, self.config)
        self.assertEqual(len(rows), 4)
        self.assertIsNone(rows[0]["malicious"])

    def test_missing_log(self):
        with TemporaryDirectory() as folder, self.assertLogs():
            files = read_log(Path(folder) / "missing.log")
        rows = analyze(files, self.results, self.config)
        self.assertEqual(len(rows), 4)
        self.assertIsNone(rows[0]["hosts"])

    def test_corrupt_lines(self):
        with TemporaryDirectory() as folder, self.assertLogs():
            path = Path(folder) / "broken.log"
            path.write_bytes(b"bad\n\xff\n{}\n" + self.log.read_bytes())
            self.assertEqual(read_log(path), self.files)

    @patch("sources.requests.get")
    def test_api_success(self, get):
        item = json.loads(self.samples.read_text(encoding="utf-8"))[1]
        digest = item["data"]["id"]
        get.return_value.status_code = 200
        get.return_value.json.return_value = item
        self.config["vt_api_key"] = "test"
        result = query_vt([digest], self.config)
        self.assertEqual(result[digest], (1, "VirusTotal API"))
        self.assertTrue(get.call_args.args[0].endswith(digest))

    @patch("sources.requests.get")
    def test_limit(self, get):
        self.config["vt_api_key"] = "test"
        get.return_value.status_code = 429
        with self.assertLogs() as log:
            self.assertEqual(query_vt(self.files, self.config), {})
        self.assertIn("429", log.output[0])
        self.assertEqual(get.call_count, 1)

    @patch("sources.requests.get")
    def test_network_errors(self, get):
        self.config["vt_api_key"] = "test"
        get.side_effect = [requests.Timeout, requests.ConnectionError]
        with self.assertLogs():
            self.assertEqual(query_vt(list(self.files)[:2], self.config), {})
        self.assertEqual(get.call_count, 2)

    @patch("main.requests.post")
    def test_telegram(self, post):
        self.config.update(telegram_token="test", telegram_chat_id="test")
        post.return_value.json.return_value = {"ok": True}
        self.assertEqual(notify("Проверка", self.config),
                         "Telegram доставлено")
        post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
