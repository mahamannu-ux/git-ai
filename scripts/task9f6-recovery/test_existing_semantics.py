"""Run the reference's 23 pure tests with scratch redirected to OUR worktree.

Reading/compiling definitions only: no reference-worktree writes, bytecode,
providers, native calls, privileged commands or runtime files.
"""
from pathlib import Path
import sys
import types
import unittest
import recovery


def module(name, filename):
    path = recovery.OLD / 'scripts/task9f6' / filename
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value


def load_tests(loader, tests, pattern):
    smoke = module('intel_smoke', 'intel_smoke.py')
    smoke.ROOT = recovery.ROOT
    module('codex_probe', 'codex_probe.py')
    suite = unittest.TestSuite()
    for name in ('test_intel_smoke', 'test_codex_probe'):
        suite.addTests(loader.loadTestsFromModule(module('reference_' + name, name + '.py')))
    return suite
