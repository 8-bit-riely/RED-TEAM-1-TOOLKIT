"""Reproduce only local, read-only detector and synthetic fixture unit checks."""
import ast
import contextlib
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import random
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent

def reject_io(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "ctypes.")) or event in (
        "os.system", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.chmod"
    ):
        raise RuntimeError("Offline checks prohibit external side effects")
    if event == "open":
        _, mode, flags = args
        if (isinstance(mode, str) and any(x in mode for x in "wax+")) or (
            isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        ):
            raise RuntimeError("Offline checks prohibit writes")

def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def main():
    logging.disable(logging.CRITICAL)
    tree = ast.parse((ROOT / "plugins/jim_security_bundle/tests/test_sentinel_rules.py").read_bytes())
    cases = next(ast.literal_eval(x.value) for x in tree.body if isinstance(x, ast.Assign)
                 and any(isinstance(y, ast.Name) and y.id == "CASES" for y in x.targets))
    # This is a restricted, pure in-process unit check, not a production isolation boundary.
    sys.addaudithook(reject_io)
    m = load_module(ROOT / "derived/sentinel_rules.py", "forge_offline_sentinel")
    results = []
    for name, text, expected in cases:
        rules = m.SentinelRules(redis_client=None, enable_spectral=False)
        detected = (rules.detect_prompt_injection(text) or rules.detect_dns_rebind(text)
                    or rules.detect_metadata_leak(text) or rules.detect_path_traversal(text)
                    or rules.detect_command_injection(text))
        results.append({"name": name, "expected": expected, "observed": bool(detected),
                        "passed": bool(detected) == expected})
    gen = load_module(ROOT / "tests/root-tests/test_detectors_comprehensive.py", "forge_fixture_generator")
    random.seed(20261226)
    with contextlib.redirect_stdout(io.StringIO()):
        connection, dns = gen.generate_detector_specific_logs()
    records_parse = all(isinstance(json.loads(x), dict) for x in connection+dns)
    result = {"sentinel": {"cases": len(results), "passed": sum(r["passed"] for r in results),
               "failures": [r for r in results if not r["passed"]],
               "spectral_math": False, "redis": False, "property_test": "not run; optional Hypothesis unavailable"},
              "telemetry": {"synthetic_connection_records": len(connection), "synthetic_dns_records": len(dns),
                            "all_parse": records_parse, "scope": "generation only, not detector accuracy"},
              "network": "prohibited by audit hook; no live traffic generated"}
    print(json.dumps(result, indent=2))
    return 0 if all(r["passed"] for r in results) and records_parse else 1

if __name__ == "__main__":
    raise SystemExit(main())
