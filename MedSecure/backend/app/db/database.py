
from pathlib import Path
import sqlite3


# Database location: backend/data/kavach.db
BACKEND_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BACKEND_DIR / "data"
DB_PATH = DATA_DIR / "kavach.db"


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS units (
    unit_id TEXT PRIMARY KEY,
    product_id TEXT NOT NULL,
    batch_no TEXT NOT NULL,
    expiry_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'MANUFACTURED'
        CHECK (status IN (
            'MANUFACTURED',
            'IN_TRANSIT',
            'AT_DISTRIBUTOR',
            'AT_HOSPITAL',
            'AT_PHARMACY',
            'DISPENSED',
            'ADMINISTERED',
            'CONTAINER_DESTROYED',
            'RECALLED'
        )),
    current_custodian_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custody_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_custodian_id TEXT,
    to_custodian_id TEXT,
    actor_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    location_id TEXT,
    occurred_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    idempotency_key TEXT UNIQUE,
    FOREIGN KEY (unit_id) REFERENCES units(unit_id)
);

CREATE INDEX IF NOT EXISTS idx_custody_unit
ON custody_events(unit_id);

CREATE TABLE IF NOT EXISTS scan_logs (
    scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id TEXT,
    scan_result TEXT NOT NULL,
    signature_valid INTEGER
        CHECK (signature_valid IN (0, 1) OR signature_valid IS NULL),
    cdp_result TEXT,
    online_status TEXT NOT NULL,
    device_id TEXT,
    location_id TEXT,
    scanned_at TEXT NOT NULL,
    FOREIGN KEY (unit_id) REFERENCES units(unit_id)
);

CREATE INDEX IF NOT EXISTS idx_scans_unit
ON scan_logs(unit_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id TEXT,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED')),
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY (unit_id) REFERENCES units(unit_id)
);

CREATE INDEX IF NOT EXISTS idx_incidents_status
ON incidents(status);

CREATE TABLE IF NOT EXISTS recalls (
    recall_id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_no TEXT NOT NULL,
    reason TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    issued_by_role TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'CANCELLED')),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recalls_batch
ON recalls(batch_no);

CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_recall_per_batch
ON recalls(batch_no)
WHERE status = 'ACTIVE';

"""


def get_connection():
    """Create a SQLite connection with foreign-key checks enabled."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection



def initialize_database():
    """Create tables and safely migrate existing scan logs."""
    with get_connection() as connection:
        connection.executescript(SCHEMA)

        # Check existing scan_logs columns.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(scan_logs)"
            ).fetchall()
        }

        # Add missing columns without deleting existing records.
        if "client_scan_id" not in columns:
            connection.execute(
                "ALTER TABLE scan_logs ADD COLUMN client_scan_id TEXT"
            )

        if "signed_payload" not in columns:
            connection.execute(
                "ALTER TABLE scan_logs ADD COLUMN signed_payload TEXT"
            )

        if "synced_at" not in columns:
            connection.execute(
                "ALTER TABLE scan_logs ADD COLUMN synced_at TEXT"
            )

        # A client scan ID can only be synchronized once.
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_client_id
            ON scan_logs(client_scan_id)
            WHERE client_scan_id IS NOT NULL
        """)



if __name__ == "__main__":
    initialize_database()
    print(f"Database initialized successfully: {DB_PATH}")
