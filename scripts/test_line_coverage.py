"""Exercise exact coverage comparison and refusal of incomplete evidence."""

import unittest

if __package__:
    from .line_coverage_cases import MODULES
else:
    from line_coverage_cases import MODULES


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(loader.loadTestsFromModule(module) for module in MODULES)


if __name__ == "__main__":
    unittest.main()
