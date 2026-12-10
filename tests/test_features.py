import os, sqlite3, tempfile, unittest
from features import make_db_backup

class FeatureServiceTests(unittest.TestCase):
    def test_sqlite_backup_is_created_and_readable(self):
        with tempfile.TemporaryDirectory() as folder:
            db=os.path.join(folder,'aegis.db')
            c=sqlite3.connect(db)
            c.execute('CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT)')
            c.execute('INSERT INTO users(username) VALUES(?)',('preserved-user',))
            c.commit(); c.close()
            path=make_db_backup(db,os.path.join(folder,'backups'),keep=2)
            self.assertTrue(os.path.isfile(path))
            b=sqlite3.connect(path)
            row=b.execute('SELECT username FROM users').fetchone()
            check=b.execute('PRAGMA integrity_check').fetchone()[0]
            b.close()
            self.assertEqual(row[0],'preserved-user')
            self.assertEqual(check,'ok')

if __name__=='__main__': unittest.main()
