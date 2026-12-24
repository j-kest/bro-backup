# SPDX-License-Identifier: AGPL-3.0-or-later
"""The app does not start on an empty folder where a locked dataset should be."""
import os
import tempfile
import unittest
from unittest import mock

import _env  # noqa: F401

from bro import web  # noqa: F401  (web first: the modules import each other)
from bro import server

ID = "ab" * 16


class DataFolder(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        mock.patch.object(server, "DATA_DIR", self.dir).start()
        mock.patch.dict(os.environ, {"BRO_DATA_ID": ID}).start()
        self.addCleanup(mock.patch.stopall)

    def mark(self, text):
        with open(os.path.join(self.dir, ".bro-data-id"), "w") as f:
            f.write(text)

    def test_right_folder(self):
        self.mark(ID + "\n")
        self.assertIsNone(server.data_folder_problem())

    def test_not_checked_without_an_id(self):
        with mock.patch.dict(os.environ, {"BRO_DATA_ID": ""}):
            self.assertIsNone(server.data_folder_problem())

    def test_other_installation(self):
        self.mark("cd" * 16)
        self.assertIn("another installation", server.data_folder_problem())

    def test_empty_folder_stops_before_anything_is_written(self):
        with mock.patch.object(server.time, "sleep") as wait, mock.patch.object(server, "init") as init, \
                self.assertRaises(SystemExit) as stop:
            server.serve()
        self.assertEqual(stop.exception.code, 1)
        wait.assert_called_once()
        init.assert_not_called()
        self.assertEqual(os.listdir(self.dir), [])

    def test_emergency_commands_stop_too(self):
        with mock.patch("builtins.print") as out:
            self.assertEqual(server.cli(["reset-password"]), 1)
        self.assertIn("Nothing was changed", out.call_args[0][0])
        self.assertEqual(os.listdir(self.dir), [])


if __name__ == "__main__":
    unittest.main()
