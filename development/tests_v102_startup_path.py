"""Regression tests for the non-blocking installation path advisory."""
import unittest
from pathlib import PureWindowsPath

from app.paths import installation_path_warning


class InstallationPathWarningTests(unittest.TestCase):
    def test_cyrillic_paths(self):
        for path in (
            r'E:\разработки\RVATrace',
            r'C:\Users\Иван\RVATrace',
            r'D:\РВАТрейс',
            r'C:\Їжак\RVATrace',
            r'C:\Ё\RVATrace',
        ):
            with self.subTest(path=path):
                warning = installation_path_warning(PureWindowsPath(path))
                self.assertIn(path, warning)
                self.assertIn('Ghidra', warning)
                self.assertIn('не запрещает', warning)

    def test_non_cyrillic_paths(self):
        for path in (
            r'E:\RVATrace',
            r'C:\Program Files (x86)\RVATrace',
            r'C:\Tools\RVATrace-1.0.2',
            r'C:\Café\RVATrace',
            r'\\server\share\RVATrace',
        ):
            with self.subTest(path=path):
                self.assertEqual(installation_path_warning(PureWindowsPath(path)), '')


if __name__ == '__main__':
    unittest.main()
