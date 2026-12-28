"""Independent VD readers share the transactional runtime connection."""
from concurrent.futures import ThreadPoolExecutor
import threading

from dnlab_runtime.journal import Journal


def test_independent_readers_keep_the_original_row(tmp_path):
    journal=Journal(tmp_path/'journal')
    try:
        with journal.transaction():
            journal.db.execute('CREATE TABLE original (id TEXT PRIMARY KEY,payload TEXT NOT NULL)')
            journal.db.execute('INSERT INTO original VALUES (?,?)',('owned','x'*2048))
        barrier=threading.Barrier(5)
        def read():
            barrier.wait(timeout=5)
            for _ in range(200):
                row=journal.db.execute('SELECT * FROM original WHERE id=?',('owned',)).fetchone()
                assert row is not None and tuple(row)==('owned','x'*2048)
            return True
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures=[pool.submit(read) for _ in range(5)]
            assert all(f.result(timeout=15) for f in futures)
    finally:journal.close()
