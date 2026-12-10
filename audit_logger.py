
import sqlite3
from pathlib import Path
from datetime import datetime


# ==========================================
# DATABASE PATH
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "cybershield.db"


# ==========================================
# CREATE AUDIT TABLE
# ==========================================

def create_audit_table():

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                detection_id INTEGER,
                alert_id INTEGER,
                performed_by TEXT DEFAULT 'SYSTEM'
            )
        """)

        connection.commit()
        print("Security audit log table created successfully!")

    finally:
        connection.close()


# ==========================================
# LOG AUDIT EVENT
# ==========================================

def log_audit_event(
    event_type,
    description,
    detection_id=None,
    alert_id=None,
    performed_by="SYSTEM"
):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.execute("""
            INSERT INTO audit_logs (
                timestamp,
                event_type,
                description,
                detection_id,
                alert_id,
                performed_by
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            event_type,
            description,
            detection_id,
            alert_id,
            performed_by
        ))

        connection.commit()

        return cursor.lastrowid

    finally:
        connection.close()


# ==========================================
# GET AUDIT LOGS
# ==========================================

def get_audit_logs():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.execute("""
            SELECT *
            FROM audit_logs
            ORDER BY id DESC
        """)

        logs = [dict(row) for row in cursor.fetchall()]

        return logs

    finally:
        connection.close()


# ==========================================
# TEST AUDIT LOGGER
# ==========================================

if __name__ == "__main__":

    create_audit_table()

    print("Audit log table test completed.")

    print(
        "Existing audit records:",
        len(get_audit_logs())
    )
