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


class Sqlite(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "service.db")

    def test_one_row_per_user_and_only_the_next_revision(self):
        from pai_device.sqlite_storage import SqliteStorage
        a, b = SqliteStorage(self.path, "user-a"), SqliteStorage(self.path, "user-b")
        self.assertIsNone(a.load())
        a.save({"rev": 1, "who": "a"})
        b.save({"rev": 1, "who": "b"})
        a.save({"rev": 2, "who": "a", "name": "é"})
        for stale in [{"rev": 2}, {"rev": 1}, {"rev": 4}, {}]:
            with self.assertRaises(StaleStateError, msg=stale):
                SqliteStorage(self.path, "user-a").save(stale)
        self.assertEqual(a.load(), {"rev": 2, "who": "a", "name": "é"})
        self.assertEqual(b.load(), {"rev": 1, "who": "b"})
        a.delete()
        self.assertIsNone(a.load())
        self.assertEqual(b.load(), {"rev": 1, "who": "b"})

    def test_of_several_writers_at_once_exactly_one_wins_each_revision(self):
        import threading
        from pai_device.sqlite_storage import SqliteStorage
        SqliteStorage(self.path, "u").save({"rev": 1})
        for rev in range(2, 22):
            won = []
            barrier = threading.Barrier(4)

            def write(name, rev=rev, won=won, barrier=barrier):
                barrier.wait()
                try:
                    SqliteStorage(self.path, "u").save({"rev": rev, "by": name})
                    won.append(name)
                except StaleStateError:
                    pass

            threads = [threading.Thread(target=write, args=(f"w{i}",)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(won), 1, f"revision {rev}")
            self.assertEqual(SqliteStorage(self.path, "u").load(), {"rev": rev, "by": won[0]})

    def test_a_device_works_on_it(self):
        from pai_device import PaiDevice
        from pai_device.sqlite_storage import SqliteStorage
        device = PaiDevice(SqliteStorage(self.path, "u"), kind="cloud", device_category="ai_desk_device", maker="M", model="m", name="n")
        self.assertEqual(device.status, "unpaired")
        self.assertEqual(device.unpair()["events"], [])
        self.assertEqual(SqliteStorage(self.path, "u").load()["rev"], 1)


if __name__ == "__main__":
    unittest.main()
