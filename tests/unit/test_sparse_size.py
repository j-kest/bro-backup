# SPDX-License-Identifier: AGPL-3.0-or-later
"""A sparse file (a disk image of Active Backup for Business) counts with the data it holds, not its size."""
import os
import tempfile
import unittest

import _env  # noqa: F401

from bro import core


class SparseSize(unittest.TestCase):
    def test_sparse_image_counts_its_data(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "disk.img")
        with open(p, "wb") as f:
            f.write(b"x" * 1024 * 1024)
            f.truncate(4 * 1024 ** 3)  # a 4 GiB disk with 1 MiB written
        st = os.lstat(p)
        if st.st_blocks * 512 >= st.st_size // 2:
            self.skipTest("this filesystem has no sparse files")
        self.assertLess(core.tree_size(d), 64 * 1024 * 1024)
        self.assertGreaterEqual(core.tree_size(d), 1024 * 1024)
        self.assertLess(core.tree_size(d, skips=core.Skips([], 0)), 64 * 1024 * 1024)

    def test_normal_file_counts_its_size(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.bin"), "wb") as f:
            f.write(b"y" * 5000)
        self.assertEqual(core.tree_size(d), 5000)


if __name__ == "__main__":
    unittest.main()


class SharedOnce(unittest.TestCase):
    def test_overlapping_pieces_count_once(self):
        sizes = {}
        shared = [(0, 100, "a"), (50, 150, "b"), (0, 100, "b"), (200, 210, "b")]
        core.shared_once(shared, sizes)
        self.assertEqual(sizes, {"a": 100, "b": 60})
        self.assertEqual(shared, [])

    def test_merge_keeps_the_bytes(self):
        shared = [(0, 100, "a"), (100, 150, "b"), (300, 400, "a"), (310, 320, "b")]
        core._merge(shared)
        self.assertEqual(shared, [(0, 150, "a"), (300, 400, "a")])

    @unittest.skipUnless(os.environ.get("BRO_TEST_BTRFS"), "set BRO_TEST_BTRFS to a folder on btrfs")
    def test_reflinked_versions_on_btrfs(self):
        import subprocess
        root = tempfile.mkdtemp(dir=os.environ["BRO_TEST_BTRFS"])
        os.makedirs(os.path.join(root, "v1"))
        with open(os.path.join(root, "v1", "0.img"), "wb") as f:
            f.write(os.urandom(80 * 1024 * 1024))
            f.truncate(1024 ** 3)
        for i in range(2, 5):  # every version a reflinked copy with 4 MiB changed, as Active Backup for Business
            os.makedirs(os.path.join(root, f"v{i}"))
            subprocess.run(["cp", "--reflink=always", os.path.join(root, f"v{i - 1}", "0.img"),
                            os.path.join(root, f"v{i}", "0.img")], check=True)
            with open(os.path.join(root, f"v{i}", "0.img"), "r+b") as f:
                f.seek(i * 8 * 1024 * 1024)
                f.write(os.urandom(4 * 1024 * 1024))
        os.sync()
        self.assertEqual(core.tree_size(root) // (1024 * 1024), 80 + 3 * 4)


class ActiveBackupForBusiness(unittest.TestCase):
    def setUp(self):
        _env.reset()

    def make_share(self):
        d = tempfile.mkdtemp()
        for sub, n in (("@ActiveBackup/store", 7000), ("ActiveBackupData/PC-1/ActiveBackup_2026-12-14_180846", 90000)):
            os.makedirs(os.path.join(d, sub))
            with open(os.path.join(d, sub, "data"), "wb") as f:
                f.write(b"z" * n)
        return d

    def test_virtual_versions_are_skipped(self):
        d = self.make_share()
        self.assertEqual(core.tree_size(d, skips=core.Skips.from_settings()), 7000)  # only @ActiveBackup
        self.assertIn("ActiveBackupData", core.exclude_patterns())

    def test_setting_off_counts_them(self):
        with core.mutate() as st:
            st["settings"]["exclude_abb_virtual"] = False
        d = self.make_share()
        self.assertEqual(core.tree_size(d, skips=core.Skips.from_settings()), 97000)
        self.assertNotIn("ActiveBackupData", core.exclude_patterns())


class PickerLeftOut(unittest.TestCase):
    def setUp(self):
        _env.reset()

    def test_active_backup_data_shows_as_skipped(self):
        from bro import nas
        share = os.path.join(core.NAS_DIR, "ActiveBackupforBusiness")
        os.makedirs(os.path.join(share, "ActiveBackupData", "PC-1"), exist_ok=True)
        abd = os.path.join(share, "ActiveBackupData")
        self.assertEqual(nas.left_out([share, abd, os.path.join(abd, "PC-1")]), [abd, os.path.join(abd, "PC-1")])
        known, _ = nas.folder_sizes([abd])
        self.assertEqual(known, {abd: 0})
