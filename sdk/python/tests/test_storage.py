"""The file storage: one state per file, durable, and never overwritten by a stale copy."""
import json
import os
import stat
import tempfile
import unittest

from pai_device import FileStorage, StaleStateError


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "users", "u1", "state.json")

    def test_makes_its_folder_and_keeps_the_file_private(self):
        storage = FileStorage(self.path)
        self.assertIsNone(storage.load())
        storage.save({"rev": 1, "name": "é"})
        self.assertEqual(storage.load(), {"rev": 1, "name": "é"})
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.path)).st_mode), 0o700)
        self.assertEqual([n for n in os.listdir(os.path.dirname(self.path)) if n.endswith(".tmp")], [])

    def test_accepts_only_the_next_revision(self):
        first, second = FileStorage(self.path), FileStorage(self.path)
        first.save({"rev": 1})
        first.save({"rev": 2, "cache": {}})
        for stale in [{"rev": 2, "cache": {"old": 1}}, {"rev": 1}, {"rev": 4}, {}]:
            with self.assertRaises(StaleStateError, msg=stale):
                second.save(stale)
        self.assertEqual(second.load(), {"rev": 2, "cache": {}})
        second.save({"rev": 3})
        self.assertEqual(first.load(), {"rev": 3})

    def test_of_two_writers_at_once_exactly_one_wins_each_revision(self):
        import threading
        FileStorage(self.path).save({"rev": 1, "by": "start"})
        for rev in range(2, 42):
            outcomes = []
            barrier = threading.Barrier(4)

            def write(name, rev=rev, outcomes=outcomes, barrier=barrier):
                barrier.wait()
                try:
                    FileStorage(self.path).save({"rev": rev, "by": name})
                    outcomes.append(name)
                except StaleStateError:
                    pass

            threads = [threading.Thread(target=write, args=(f"w{i}",)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(outcomes), 1, f"revision {rev}")
            self.assertEqual(FileStorage(self.path).load(), {"rev": rev, "by": outcomes[0]})

    def test_a_save_that_fails_while_writing_leaves_the_old_state_whole(self):
        from unittest import mock
        storage = FileStorage(self.path)
        storage.save({"rev": 1, "keep": True})
        for broken in ("os.fsync", "os.replace"):
            with mock.patch(broken, side_effect=OSError("disk full")), self.assertRaises(OSError):
                storage.save({"rev": 2})
            self.assertEqual(storage.load(), {"rev": 1, "keep": True}, broken)
        storage.save({"rev": 2})
        self.assertEqual(storage.load(), {"rev": 2})

    def test_a_refused_or_failed_save_leaves_the_old_state_whole(self):
        storage = FileStorage(self.path)
        storage.save({"rev": 1, "keep": True})
        with self.assertRaises((TypeError, ValueError)):
            storage.save({"rev": 2, "bad": object()})
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"rev": 1, "keep": True})


if __name__ == "__main__":
    unittest.main()
