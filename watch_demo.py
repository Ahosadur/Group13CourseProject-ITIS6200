
"""Live + demonstration monitor for the password-migration Flask app.

Start Flask first, then run this in a second PowerShell window.

Monitors:
- Real application security events
- Automated dashboard test events
- Migration events
- Security audit events
- Authentication attempt events, when available
- Account hash-scheme and migration-status changes

Passwords, password hashes, session secrets, and CSRF tokens are
never queried or displayed.
"""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parent
DB = ROOT / "data" / "users.db"
POLL_SECONDS = 0.20

# Tables containing event/history records.
EVENT_TABLES = (
    "live_security_events",
    "demo_events",
    "migration_events",
    "security_events",
    "auth_attempts",
)

# Only these fields may be printed from event records.
SAFE_FIELDS = {
    "event_id",
    "run_id",
    "event_type",
    "scenario",
    "stage",
    "username",
    "user_id",
    "source_ip",
    "attempt_no",
    "account_attempts",
    "ip_attempts",
    "attempts_total",
    "credential_label",
    "outcome",
    "detail",
    "details",
    "created_at",
    "timestamp",
    "status",
    "hash_scheme",
    "migration_status",
}

# Never display fields that could expose credentials or secrets.
SENSITIVE_PARTS = (
    "password",
    "passwd",
    "hash",
    "secret",
    "token",
    "credential",
    "cookie",
)


def connect():
    db = sqlite3.connect(DB, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def table_exists(db, name):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone() is not None


def table_columns(db, table):
    return {
        row["name"]
        for row in db.execute(
            f'PRAGMA table_info("{table}")'
        ).fetchall()
    }


def safe_value(name, value):
    lower_name = name.lower()

    if any(part in lower_name for part in SENSITIVE_PARTS):
        return None

    if name not in SAFE_FIELDS:
        return None

    if value is None:
        return None

    return str(value)


def timestamp_value(value):
    """Convert numeric Unix timestamps and ISO timestamps to Unix time."""

    if value is None or value == "":
        return 0.0

    # SQLite auth_attempts.created_at may be stored as a Unix timestamp.
    if isinstance(value, (int, float)):
        return float(value)

    text_value = str(value).strip()

    # Also handle numeric timestamps stored as strings.
    try:
        return float(text_value)
    except (ValueError, TypeError):
        pass

    # Handle ISO timestamps, including UTC timestamps ending in Z.
    try:
        parsed = datetime.fromisoformat(
            text_value.replace("Z", "+00:00")
        )

        # Treat timestamps without timezone information as local time.
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()

        return parsed.timestamp()

    except (ValueError, TypeError, OverflowError):
        return 0.0


def stamp(value):
    if value is None or value == "":
        return "time unavailable"

    try:
        unix_time = timestamp_value(value)

        if unix_time == 0:
            return str(value)

        return datetime.fromtimestamp(
            unix_time,
            tz=timezone.utc,
        ).astimezone().strftime("%H:%M:%S")

    except (ValueError, TypeError, OverflowError, OSError):
        return str(value)


def print_event(table, row):
    data = dict(row)

    timestamp = (
        data.get("created_at")
        or data.get("timestamp")
        or "time unavailable"
    )

    if table == "live_security_events":
        category = "REAL APPLICATION REQUEST"
    elif table == "demo_events":
        category = "AUTOMATED DASHBOARD TEST"
    elif table == "migration_events":
        category = "PASSWORD MIGRATION"
    elif table == "security_events":
        category = "SECURITY AUDIT"
    elif table == "auth_attempts":
        category = "AUTHENTICATION ATTEMPT"
    else:
        category = table.upper()

    event_type = (
        data.get("event_type")
        or data.get("scenario")
        or data.get("stage")
        or "EVENT"
    )

    outcome = data.get("outcome") or data.get("status") or ""

    print()
    print("=" * 80)
    print(
        f"[{stamp(timestamp)}] {category} | "
        f"{str(event_type).replace('_', ' ').upper()}"
    )

    if outcome:
        print(f"  Outcome      : {outcome}")

    # Print only explicitly approved, non-sensitive fields.
    display_order = (
        "run_id",
        "username",
        "user_id",
        "source_ip",
        "attempt_no",
        "account_attempts",
        "ip_attempts",
        "attempts_total",
        "credential_label",
        "hash_scheme",
        "migration_status",
        "detail",
        "details",
    )

    for field in display_order:
        if field not in data:
            continue

        value = safe_value(field, data[field])

        if value is not None:
            label = field.replace("_", " ").title()
            print(f"  {label:<13}: {value}")

    print("=" * 80)


def get_latest_id(db, table):
    columns = table_columns(db, table)

    if "event_id" in columns:
        return db.execute(
            f'SELECT COALESCE(MAX(event_id), 0) FROM "{table}"'
        ).fetchone()[0]

    return db.execute(
        f'SELECT COALESCE(MAX(rowid), 0) FROM "{table}"'
    ).fetchone()[0]


def get_new_events(db, table, last_id):
    columns = table_columns(db, table)

    if "event_id" in columns:
        return db.execute(
            f'SELECT * FROM "{table}" '
            f'WHERE event_id > ? ORDER BY event_id',
            (last_id,),
        ).fetchall()

    return db.execute(
        f'SELECT rowid AS monitor_rowid, * FROM "{table}" '
        f'WHERE rowid > ? ORDER BY rowid',
        (last_id,),
    ).fetchall()


def get_account_states(db):
    if not table_exists(db, "users"):
        return {}

    columns = table_columns(db, "users")

    required = {
        "user_id",
        "username",
        "hash_scheme",
        "migration_status",
    }

    if not required.issubset(columns):
        return {}

    rows = db.execute("""
        SELECT user_id, username, hash_scheme, migration_status
        FROM users
        ORDER BY user_id
    """).fetchall()

    return {
        row["user_id"]: (
            row["username"],
            row["hash_scheme"],
            row["migration_status"],
        )
        for row in rows
    }


def print_account_changes(previous, current):
    for user_id, state in current.items():
        old_state = previous.get(user_id)

        if old_state is None:
            continue

        if old_state != state:
            username, scheme, status = state

            print()
            print("=" * 80)
            print("[ACCOUNT STATE CHANGE]")
            print(f"  Account        : {username}")
            print(f"  Previous state : {old_state[1]} / {old_state[2]}")
            print(f"  Current state  : {scheme} / {status}")
            print("=" * 80)


def event_sort_key(item):
    """Normalize timestamps before sorting events from different tables."""
    return timestamp_value(item[0])


def main():
    if not DB.exists():
        print(f"Database not found: {DB}")
        sys.exit(1)

    try:
        with connect() as db:
            available_tables = [
                table
                for table in EVENT_TABLES
                if table_exists(db, table)
            ]

            if not available_tables and not table_exists(db, "users"):
                print("No supported monitoring tables were found.")
                print("Start the updated Flask application first.")
                sys.exit(1)

            last_ids = {
                table: get_latest_id(db, table)
                for table in available_tables
            }

            previous_accounts = get_account_states(db)

    except sqlite3.Error as exc:
        print(f"Could not open the database: {exc}")
        sys.exit(1)

    print("\n" + "=" * 80)
    print(" PASSWORD MIGRATION | COMPLETE ACTIVITY MONITOR")
    print("=" * 80)
    print(f"Database       : {DB}")
    print(f"Polling        : Every {POLL_SECONDS} seconds")
    print()
    print("MONITORING:")

    for table in available_tables:
        print(f"  [ON] {table}")

    if not available_tables:
        print("  [ON] Account-state monitoring only")

    print()
    print("Also watching account hash-scheme and migration-status changes.")
    print("Privacy: password and hash fields are never displayed.")
    print("Waiting for new activity...")
    print("Stop with Ctrl+C.")
    print("=" * 80)

    try:
        while True:
            try:
                with connect() as db:
                    combined = []

                    for table in available_tables:
                        rows = get_new_events(
                            db,
                            table,
                            last_ids[table],
                        )

                        for row in rows:
                            data = dict(row)

                            event_id = (
                                data.get("event_id")
                                or data.get("monitor_rowid")
                            )

                            combined.append((
                                data.get("created_at")
                                or data.get("timestamp")
                                or "",
                                table,
                                row,
                                event_id,
                            ))

                    current_accounts = get_account_states(db)

                # Numeric Unix timestamps and ISO timestamps are now
                # normalized to the same type before sorting.
                combined.sort(key=event_sort_key)

                for _, table, row, event_id in combined:
                    print_event(table, row)

                    if event_id is not None:
                        last_ids[table] = max(
                            last_ids[table],
                            event_id,
                        )

                print_account_changes(
                    previous_accounts,
                    current_accounts,
                )

                previous_accounts = current_accounts

            except sqlite3.Error as exc:
                print(f"\n[MONITOR DATABASE ERROR] {exc}")

            time.sleep(POLL_SECONDS)

    except KeyboardInterrupt:
        print("\nMonitor stopped.")


if __name__ == "__main__":
    main()
