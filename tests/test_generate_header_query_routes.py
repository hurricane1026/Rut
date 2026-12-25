#!/usr/bin/env python3
"""Offline contract tests for the bounded header/query route generator."""
import copy
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "scripts/generate_header_query_routes.py"
SAMPLE = ROOT / "examples/header-query-routing.json"
GENERATED = ROOT / "examples/header-query-routing.rut"


def config():
    return {"listen": 8080, "targets": [
        {"host": "127.0.0.1", "port": 9001, "rules": [["alpha", "stable"]]},
        {"host": "127.0.0.1", "port": 9002, "rules": [["beta", "preview"]]},
    ]}


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = pathlib.Path(self.directory.name)
        self.input = self.root / "routes.json"
        self.output = self.root / "routes.rut"

    def run_generator(self, data, output=False, raw=False):
        self.input.write_text(data if raw else json.dumps(data), encoding="utf-8")
        command = [sys.executable, str(GENERATOR), str(self.input)]
        if output:
            command += ["-o", str(self.output)]
        return subprocess.run(command, capture_output=True, check=False)

    def assert_invalid(self, data, raw=False):
        self.output.write_bytes(b"sentinel")
        result = self.run_generator(data, output=True, raw=raw)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(self.output.read_bytes(), b"sentinel")
        self.output.unlink()
        result = self.run_generator(data, output=False, raw=raw)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.output.exists())

    def test_sample_is_exact_and_deterministic(self):
        sample = json.loads(SAMPLE.read_text(encoding="utf-8"))
        result = self.run_generator(sample)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, GENERATED.read_bytes())
        original = config()
        original["targets"][0]["rules"] += [["zeta", "edge"], ["gamma", "stable"]]
        first = self.run_generator(original)
        shuffled = copy.deepcopy(original)
        shuffled["targets"][0]["rules"].reverse()
        shuffled["targets"].reverse()
        second = self.run_generator(shuffled, output=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, self.output.read_bytes())

    def test_rule_group_boundaries_and_maximum(self):
        for count in (31, 32, 33, 127, 128):
            data = config()
            data["targets"] = data["targets"][:1]
            data["targets"][0]["rules"] = [[f"tenant{i:06d}", f"ch{i:06d}"] for i in range(count)]
            result = self.run_generator(data)
            self.assertEqual(result.returncode, 0, result.stderr)
            patterns = re.findall(rb'key\.matches\(re"([^"\n]+)"\)', result.stdout)
            self.assertEqual(len(patterns), (count + 31) // 32)
            self.assertTrue(all(len(pattern) <= 707 for pattern in patterns))
            for tenant, channel in data["targets"][0]["rules"]:
                self.assertEqual(sum(bool(re.fullmatch(p.decode(), tenant + ":" + channel))
                                     for p in patterns), 1)
            self.assertFalse(any(re.fullmatch(p.decode(), "tenant000000:ch000001") for p in patterns))
        data = {"listen": 8080, "targets": []}
        expected = {}
        for target in range(4):
            rules = [[f"t{target}{i:010d}", f"c{i:07d}"] for i in range(128)]
            data["targets"].append({"host": "127.0.0.1", "port": 9001 + target, "rules": rules})
            expected.update({tenant + ":" + channel: target for tenant, channel in rules})
        result = self.run_generator(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        patterns = re.findall(rb'key\.matches\(re"([^"\n]+)"\)', result.stdout)
        self.assertEqual(len(patterns), 16)
        self.assertTrue(all(len(pattern) <= 707 for pattern in patterns))
        for key, target in expected.items():
            matches = [index // 4 for index, p in enumerate(patterns) if re.fullmatch(p.decode(), key)]
            self.assertEqual(matches, [target])
        self.assertFalse(any(re.fullmatch(p.decode(), "t00000000000:c0000001") for p in patterns))

    def test_exact_pairs_with_shared_components(self):
        data = config()
        data["targets"][0]["rules"] = [["shared", "stable"], ["other", "preview"]]
        data["targets"][1]["rules"] = [["shared", "preview"], ["other", "stable"]]
        result = self.run_generator(data)
        self.assertEqual(result.returncode, 0, result.stderr)
        patterns = re.findall(rb'key\.matches\(re"([^"\n]+)"\)', result.stdout)
        self.assertEqual(len(patterns), 2)
        expected = {"shared:stable": 0, "other:preview": 0,
                    "shared:preview": 1, "other:stable": 1}
        for key, target in expected.items():
            self.assertEqual([i for i, p in enumerate(patterns) if re.fullmatch(p.decode(), key)], [target])
        self.assertFalse(any(re.fullmatch(p.decode(), "shared:unknown") for p in patterns))

    def test_invalid_schema_endpoints_and_rules(self):
        bad = []
        for listen in (0, 65536, True, "8080"):
            value = config(); value["listen"] = listen; bad.append(value)
        for host in ("127.00.0.1", "localhost", "0.0.0.0", "224.0.0.1", "255.255.255.255"):
            value = config(); value["targets"][0]["host"] = host; bad.append(value)
        for port in (0, 65536, False, "9001", 8080):
            value = config(); value["targets"][0]["port"] = port; bad.append(value)
        for rules in ([], [["", "stable"]], [["a" * 13, "stable"]], [["alpha", "b" * 9]],
                      [["a:b", "x"]], [["a", "x.y"]], [["alpha", "stable"], ["alpha", "stable"]],
                      [["x", "y"]] * 129, [["x"]], ["x"]):
            value = config(); value["targets"][0]["rules"] = rules; bad.append(value)
        value = config(); value["targets"] = []; bad.append(value)
        value = config(); value["targets"] *= 3; bad.append(value)
        value = config(); value["targets"][1]["rules"] = [["alpha", "stable"]]; bad.append(value)
        value = config(); value["targets"][1]["port"] = 9001; bad.append(value)
        value = config(); value["extra"] = 1; bad.append(value)
        value = config(); value["targets"][0]["extra"] = 1; bad.append(value)
        for value in bad:
            with self.subTest(value=value):
                self.assert_invalid(value)
        self.assert_invalid('{"listen":8080,"listen":8081,"targets":[]}', raw=True)
        self.assert_invalid('{"listen":8080,"targets":[{"host":"127.0.0.1","port":9001,"port":9002,"rules":[["a","b"]]}]}', raw=True)
        self.assert_invalid(" " * 65537, raw=True)


if __name__ == "__main__":
    unittest.main()
