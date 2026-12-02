
import sqlite3
from datetime import datetime


DATABASE_NAME = "sentinel.db"


def create_table():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            scan_date TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def save_scan(url, domain, score, risk):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (url, domain, risk_score, risk_level, scan_date)
        VALUES (?, ?, ?, ?, ?)
    """, (
        url,
        domain,
        score,
        risk,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    connection.commit()
    connection.close()


def get_scan_history():
    
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """)

    history = cursor.fetchall()
    connection.close()

    return history


def get_dashboard_stats():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            COUNT(*),
            SUM(CASE WHEN risk_level = 'Safe' THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'Suspicious' THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'Dangerous' THEN 1 ELSE 0 END)
        FROM scan_history
    """)

    row = cursor.fetchone()
    connection.close()

    return {
        "total": row[0] or 0,
        "safe": row[1] or 0,
        "suspicious": row[2] or 0,
        "dangerous": row[3] or 0
    }

def clear_scan_history():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM scan_history")
    cursor.execute(
        "DELETE FROM sqlite_sequence WHERE name = 'scan_history'"
    )

    connection.commit()
    connection.close()
