import sqlite3
from datetime import datetime

DB_PATH = 'scans.db'

def init_db():
    """
    Initialize the database and create tables.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            status TEXT NOT NULL,
            confidence REAL NOT NULL,
            timestamp TEXT NOT NULL,
            features TEXT,
            reason TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_scan(url, status, confidence, features=None, reason=None):
    """
    Save a scan result to the database.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().isoformat()
    features_str = str(features) if features else None
    cursor.execute('''
        INSERT INTO scans (url, status, confidence, timestamp, features, reason)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (url, status, confidence, timestamp, features_str, reason))
    conn.commit()
    conn.close()

def get_recent_scans(limit=100):
    """
    Retrieve recent scan results.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT url, status, confidence, timestamp, features, reason
        FROM scans
        ORDER BY timestamp DESC
        LIMIT ?
    ''', (limit,))
    rows = cursor.fetchall()
    conn.close()
    scans = []
    for row in rows:
        scans.append({
            'url': row[0],
            'status': row[1],
            'confidence': row[2],
            'timestamp': row[3],
            'features': eval(row[4]) if row[4] else None,
            'reason': row[5]
        })
    return scans

def get_scan_by_url(url):
    """
    Get scan details for a specific URL.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT url, status, confidence, timestamp, features, reason
        FROM scans
        WHERE url = ?
        ORDER BY timestamp DESC
        LIMIT 1
    ''', (url,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {
            'url': row[0],
            'status': row[1],
            'confidence': row[2],
            'timestamp': row[3],
            'features': eval(row[4]) if row[4] else None,
            'reason': row[5]
        }
    return None
