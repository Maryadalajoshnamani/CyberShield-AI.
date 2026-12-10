
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "cybershield.db"


def calculate_risk(prediction, confidence):

    prediction = str(prediction).strip().upper()
    confidence = max(0.0, min(100.0, float(confidence)))

    if prediction == "PORTSCAN":
        risk_score = round(confidence)

    elif prediction == "BENIGN":
        risk_score = round(100 - confidence)

    else:
        risk_score = 50

    if risk_score < 30:
        risk_level = "LOW"

    elif risk_score < 70:
        risk_level = "MEDIUM"

    else:
        risk_level = "HIGH"

    return risk_score, risk_level


def backfill_history():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        records = connection.execute("""
            SELECT id, prediction, confidence
            FROM detection_history
            WHERE risk_level IS NULL
               OR risk_level = 'UNKNOWN'
        """).fetchall()

        updated_count = 0

        for record in records:

            risk_score, risk_level = calculate_risk(
                record["prediction"],
                record["confidence"]
            )

            connection.execute("""
                UPDATE detection_history
                SET risk_score = ?,
                    risk_level = ?
                WHERE id = ?
            """, (
                risk_score,
                risk_level,
                record["id"]
            ))

            updated_count += 1

        connection.commit()

        print("Historical risk update completed.")
        print("Records updated:", updated_count)

        print("\nUpdated Detection History:")

        updated_records = connection.execute("""
            SELECT id, prediction, confidence,
                   risk_score, risk_level
            FROM detection_history
            ORDER BY id DESC
        """).fetchall()

        for record in updated_records:
            print(dict(record))

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    backfill_history()
