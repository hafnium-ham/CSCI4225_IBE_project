"""Run the tests: python3 run_tests.py [module ...]   (this is what `make test` runs).

It ends with os._exit so Python never tears down Charm's pairing groups at shutdown.
On macOS that teardown can segfault after every test has already passed."""
import os
import sys
import unittest

names = sys.argv[1:] or ["test_all", "test_extra"]
suite = unittest.defaultTestLoader.loadTestsFromNames(names)
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.stdout.flush()
sys.stderr.flush()
os._exit(0 if result.wasSuccessful() else 1)
