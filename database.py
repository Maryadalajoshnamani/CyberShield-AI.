
import sqlite3
from pathlib import Path
from datetime import datetime


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "cybershield.db"

VALID_ALERT_STATUSES = {
    "OPEN",
    "INVESTIGATING",
    "RESOLVED"
}


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_connection():

    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row

    return connection


# ==========================================
# CREATE DATABASE TABLES
# ==========================================

def create_table():

    connection = get_connection()

    try:

        # Detection history table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS detection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                sample_index INTEGER NOT NULL,
                prediction TEXT NOT NULL,
                actual_label TEXT,
                confidence REAL NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'UNKNOWN'
            )
        """)

        # Check existing detection columns
        existing_columns = [
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(detection_history)"
            ).fetchall()
        ]

        # Add risk_score if missing
        if "risk_score" not in existing_columns:

            connection.execute("""
                ALTER TABLE detection_history
                ADD COLUMN risk_score INTEGER DEFAULT 0
            """)

        # Add risk_level if missing
        if "risk_level" not in existing_columns:

            connection.execute("""
                ALTER TABLE detection_history
                ADD COLUMN risk_level TEXT DEFAULT 'UNKNOWN'
            """)

        # Threat alerts table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS threat_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detection_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                alert_message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                FOREIGN KEY (detection_id)
                    REFERENCES detection_history(id)
            )
        """)

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ==========================================
# SAVE DETECTION
# ==========================================

def save_detection(
    sample_index,
    prediction,
    actual_label,
    confidence,
    status,
    severity,
    summary,
    risk_score=0,
    risk_level="UNKNOWN"
):

    connection = get_connection()

    try:

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        cursor = connection.execute("""
            INSERT INTO detection_history (
                timestamp,
                sample_index,
                prediction,
                actual_label,
                confidence,
                status,
                severity,
                summary,
                risk_score,
                risk_level
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            sample_index,
            prediction,
            actual_label,
            confidence,
            status,
            severity,
            summary,
            risk_score,
            risk_level
        ))

        connection.commit()

        return cursor.lastrowid

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ==========================================
# CREATE THREAT ALERT
# ==========================================

def create_threat_alert(
    detection_id,
    threat_type,
    risk_score,
    risk_level,
    alert_message
):

    connection = get_connection()

    try:

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        cursor = connection.execute("""
            INSERT INTO threat_alerts (
                detection_id,
                timestamp,
                threat_type,
                risk_score,
                risk_level,
                alert_message,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
        """, (
            detection_id,
            timestamp,
            threat_type,
            risk_score,
            risk_level,
            alert_message
        ))

        connection.commit()

        return cursor.lastrowid

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ==========================================
# GET THREAT ALERTS
# ==========================================

def get_threat_alerts():

    connection = get_connection()

    try:

        records = connection.execute("""
            SELECT *
            FROM threat_alerts
            ORDER BY id DESC
        """).fetchall()

        return [
            dict(record)
            for record in records
        ]

    finally:

        connection.close()


# ==========================================
# UPDATE ALERT STATUS
# ==========================================

def update_alert_status(alert_id, new_status):

    new_status = str(new_status).strip().upper()

    if new_status not in VALID_ALERT_STATUSES:

        raise ValueError(
            "Invalid alert status. Use OPEN, INVESTIGATING, or RESOLVED."
        )

    connection = get_connection()

    try:

        cursor = connection.execute("""
            UPDATE threat_alerts
            SET status = ?
            WHERE id = ?
        """, (
            new_status,
            alert_id
        ))

        connection.commit()

        return cursor.rowcount > 0

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ==========================================
# GET DETECTION HISTORY
# ==========================================

def get_detection_history():

    connection = get_connection()

    try:

        records = connection.execute("""
            SELECT *
            FROM detection_history
            ORDER BY id DESC
        """).fetchall()

        return [
            dict(record)
            for record in records
        ]

    finally:

        connection.close()


# ==========================================
# GET DETECTION ANALYTICS
# ==========================================

def get_detection_analytics():

    connection = get_connection()

    try:

        total = connection.execute("""
            SELECT COUNT(*) AS total
            FROM detection_history
        """).fetchone()["total"]

        prediction_rows = connection.execute("""
            SELECT prediction, COUNT(*) AS count
            FROM detection_history
            GROUP BY prediction
        """).fetchall()

        severity_rows = connection.execute("""
            SELECT severity, COUNT(*) AS count
            FROM detection_history
            GROUP BY severity
        """).fetchall()

        threat_count = connection.execute("""
            SELECT COUNT(*) AS total
            FROM detection_history
            WHERE prediction = 'PORTSCAN'
        """).fetchone()["total"]

        benign_count = connection.execute("""
            SELECT COUNT(*) AS total
            FROM detection_history
            WHERE prediction = 'BENIGN'
        """).fetchone()["total"]

        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS count
            FROM detection_history
            GROUP BY risk_level
        """).fetchall()

        return {

            "total_detections": total,

            "threat_detections": threat_count,

            "benign_detections": benign_count,

            "prediction_distribution": [
                dict(row)
                for row in prediction_rows
            ],

            "severity_distribution": [
                dict(row)
                for row in severity_rows
            ],

            "risk_distribution": [
                dict(row)
                for row in risk_rows
            ]

        }

    finally:

        connection.close()


# ==========================================
# TEST DATABASE
# ==========================================

if __name__ == "__main__":

    create_table()

    print("CyberShield AI database initialized successfully.")

    print("Detection history table verified.")

    print("Threat alerts table verified.")

    print(
        "Existing detection records:",
        len(get_detection_history())
    )

    print(
        "Existing threat alerts:",
        len(get_threat_alerts())
    )

    print("Database location:", DATABASE_PATH)
