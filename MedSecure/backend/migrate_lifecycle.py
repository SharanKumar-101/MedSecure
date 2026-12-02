
import sqlite3

from app.db.database import DB_PATH


def migrate():
    connection = sqlite3.connect(DB_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = OFF")

        current_schema = connection.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'table' AND name = 'units'"
        ).fetchone()

        if current_schema is None:
            raise RuntimeError("Units table does not exist")

        if "CONTAINER_DESTROYED" in current_schema[0]:
            print("Lifecycle migration already applied.")
            return

        connection.execute("BEGIN IMMEDIATE")

        connection.execute("""
            CREATE TABLE units_new (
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
            )
        """)

        connection.execute("""
            INSERT INTO units_new (
                unit_id,
                product_id,
                batch_no,
                expiry_date,
                status,
                current_custodian_id,
                created_at,
                updated_at
            )
            SELECT
                unit_id,
                product_id,
                batch_no,
                expiry_date,
                status,
                current_custodian_id,
                created_at,
                updated_at
            FROM units
        """)

        connection.execute("DROP TABLE units")
        connection.execute(
            "ALTER TABLE units_new RENAME TO units"
        )

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if violations:
            raise RuntimeError(
                f"Foreign key violations detected: {violations}"
            )

        connection.commit()
        print("Lifecycle database migration successful.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.close()


if __name__ == "__main__":
    migrate()
