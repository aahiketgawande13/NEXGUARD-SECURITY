"""Add-on services for NEXGUARD SECURITY 1.1."""
import os, sqlite3, shutil, tempfile
from datetime import datetime, timezone


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def make_db_backup(db_path, backup_dir, keep=14):
    """Create a consistent SQLite snapshot using SQLite's online backup API."""
    os.makedirs(backup_dir, exist_ok=True)
    if not os.path.exists(db_path):
        return None
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    final_path = os.path.join(backup_dir, f'nexguard-{stamp}.db')
    fd, temp_path = tempfile.mkstemp(prefix='.nexguard-', suffix='.tmp', dir=backup_dir)
    os.close(fd)
    try:
        src = sqlite3.connect(db_path, timeout=30)
        dst = sqlite3.connect(temp_path)
        try:
            src.backup(dst)
            integrity = dst.execute('PRAGMA integrity_check').fetchone()[0]
            if integrity != "ok":
                raise RuntimeError("SQLite backup integrity check failed: " + str(integrity))
            dst.commit()
        finally:
            dst.close(); src.close()
        os.replace(temp_path, final_path)
    except Exception:
        try: os.remove(temp_path)
        except OSError: pass
        raise
    files = sorted((os.path.join(backup_dir, f) for f in os.listdir(backup_dir) if f.startswith('nexguard-') and f.endswith('.db')), key=os.path.getmtime, reverse=True)
    for old in files[max(1, int(keep)):]:
        try: os.remove(old)
        except OSError: pass
    return final_path
