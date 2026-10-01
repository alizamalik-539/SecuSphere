import unittest

from vulnscanner.main import has_active_execution_error


class TestCliActiveErrors(unittest.TestCase):

    def test_no_active_errors(self):
        self.assertFalse(
            has_active_execution_error(
                None,
                None,
                None,
                None,
            )
        )

    def test_active_error_is_detected(self):
        self.assertTrue(
            has_active_execution_error(
                "Active checks are restricted to the local lab",
                None,
                None,
                None,
            )
        )


if __name__ == "__main__":
    unittest.main()
