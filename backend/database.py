"""
Database module for Phishing Website Detection.
Manages SQLite storage for prediction logs, history queries, and detection analytics.
"""
import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(BASE_DIR, 'database')
DB_PATH = os.path.join(DB_DIR, 'phishing_detection.db')


def init_db():
    """Initializes the database schema and performs migrations if needed."""
    if not os.path.exists(DB_DIR):
        os.makedirs(DB_DIR, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            risk_score REAL DEFAULT 0.0,
            model_name TEXT DEFAULT 'Random Forest',
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Ensure risk_score and model_name columns exist in legacy databases
    cursor.execute("PRAGMA table_info(predictions)")
    columns = [col[1] for col in cursor.fetchall()]

    if "risk_score" not in columns:
        try:
            cursor.execute("ALTER TABLE predictions ADD COLUMN risk_score REAL DEFAULT 0.0")
        except Exception:
            pass

    if "model_name" not in columns:
        try:
            cursor.execute("ALTER TABLE predictions ADD COLUMN model_name TEXT DEFAULT 'Random Forest'")
        except Exception:
            pass

    conn.commit()
    conn.close()


def log_prediction(url, prediction, risk_score=0.0, model_name="Random Forest"):
    """Logs an analysis event into the SQLite database."""
    try:
        init_db()
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute(
            '''INSERT INTO predictions (url, prediction, risk_score, model_name)
               VALUES (?, ?, ?, ?)''',
            (str(url), str(prediction), float(risk_score), str(model_name))
        )

        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Database logging error: {e}")


def get_recent_predictions(limit=15):
    """Retrieves the most recent scans from the database."""
    try:
        init_db()
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute(
            '''SELECT id, url, prediction, risk_score, model_name, timestamp
               FROM predictions ORDER BY id DESC LIMIT ?''',
            (limit,)
        )
        rows = cursor.fetchall()
        conn.close()

        results = []
        for r in rows:
            results.append({
                "id": r[0],
                "url": r[1],
                "prediction": r[2],
                "risk_score": r[3] if r[3] is not None else 0.0,
                "model_name": r[4] if r[4] is not None else "Random Forest",
                "timestamp": r[5]
            })
        return results
    except Exception as e:
        print(f"Database read error: {e}")
        return []


def get_scan_statistics():
    """Calculates overall metrics from previous scans."""
    try:
        init_db()
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM predictions")
        total_scans = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM predictions WHERE prediction LIKE '%Phishing%'")
        phishing_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM predictions WHERE prediction LIKE '%Legitimate%'")
        legit_count = cursor.fetchone()[0]

        conn.close()
        return {
            "total_scans": total_scans,
            "phishing_count": phishing_count,
            "legit_count": legit_count
        }
    except Exception:
        return {"total_scans": 0, "phishing_count": 0, "legit_count": 0}