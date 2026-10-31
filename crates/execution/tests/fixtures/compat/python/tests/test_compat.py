import asyncio
import multiprocessing
import os
import subprocess
import sys
import tempfile
import unittest

import compat


class CompatTest(unittest.TestCase):
    def test_counts_words(self):
        self.assertEqual(compat.word_count("a small project"), 3)

    def test_sums_on_threads(self):
        self.assertEqual(compat.parallel_sum(list(range(101))), 5050)

    def test_writes_and_reads_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "f")
            with open(path, "w") as f:
                f.write("written")
            with open(path) as f:
                self.assertEqual(f.read(), "written")

    def test_starts_a_child_process(self):
        done = subprocess.run([sys.executable, "-c", "print(6 * 7)"], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "42")

    def test_uses_a_process_pool(self):
        with multiprocessing.get_context("fork").Pool(2) as pool:
            self.assertEqual(pool.map(compat.square, [1, 2, 3]), [1, 4, 9])

    def test_runs_an_event_loop(self):
        async def answer():
            await asyncio.sleep(0)
            return 42

        self.assertEqual(asyncio.run(answer()), 42)


if __name__ == "__main__":
    unittest.main()
