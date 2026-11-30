
import csv
import hashlib
import secrets
import sqlite3
import time
from collections import Counter, defaultdict
from pathlib import Path

from argon2 import PasswordHasher, Type


# ------------------------------------------------------------
# PROJECT CONFIGURATION
# ------------------------------------------------------------

ROOT = Path(__file__).resolve().parent

CSV_PATH = ROOT / "data" / "ground_truth.csv"
DB_PATH = ROOT / "data" / "users.db"

ARGON_MEMORY_COST = 19456
ARGON_TIME_COST = 2
ARGON_PARALLELISM = 1

password_hasher = PasswordHasher(
    time_cost=ARGON_TIME_COST,
    memory_cost=ARGON_MEMORY_COST,
    parallelism=ARGON_PARALLELISM,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)


# ------------------------------------------------------------
# FORMATTING
# ------------------------------------------------------------

WIDTH = 72


def heading(title):
    print("\n" + "=" * WIDTH)
    print(title)
    print("=" * WIDTH)


def section(title):
    print("\n" + title)
    print("-" * WIDTH)


def result(label, value):
    print(f"{label:<43} {value}")


# ------------------------------------------------------------
# LOAD ACTUAL PROJECT DATASET
# ------------------------------------------------------------

def load_dataset():
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {CSV_PATH}")

    accounts = []

    with open(CSV_PATH, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        required = {"username", "password", "category"}

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError(
                "ground_truth.csv must contain username, password, category."
            )

        for row in reader:
            username = row["username"].strip()
            password = row["password"]
            category = row["category"].strip()

            if username and password is not None:
                accounts.append({
                    "username": username,
                    "password": password,
                    "category": category
                })

    if not accounts:
        raise ValueError("No accounts were loaded from ground_truth.csv.")

    return accounts


def print_dataset_summary(accounts):
    categories = Counter(account["category"] for account in accounts)
    unique_passwords = len({account["password"] for account in accounts})

    heading("PROJECT DATASET")

    result("Source", "data/ground_truth.csv")
    result("Accounts loaded", f"{len(accounts):,}")
    result("Unique passwords", f"{unique_passwords:,}")
    result("Duplicate password accounts", f"{len(accounts) - unique_passwords:,}")

    section("Account distribution")

    for category in ("common", "weak_variation", "strong"):
        count = categories.get(category, 0)
        percentage = count / len(accounts) * 100
        result(f"{category}", f"{count:,} ({percentage:.1f}%)")

    for category, count in sorted(categories.items()):
        if category not in ("common", "weak_variation", "strong"):
            percentage = count / len(accounts) * 100
            result(category, f"{count:,} ({percentage:.1f}%)")


# ------------------------------------------------------------
# TEST 1: HASHING PERFORMANCE ON PROJECT DATASET
# ------------------------------------------------------------

def test_hashing_performance(accounts):
    heading("TEST 1 - PASSWORD HASHING PERFORMANCE")
    print("Dataset: 1,000 project accounts")
    print("Comparison: salted SHA-256 and application Argon2id")

    print("\nArgon2id configuration used by the application:")
    result("Memory cost", f"{ARGON_MEMORY_COST:,} KiB (19 MiB)")
    result("Time cost", ARGON_TIME_COST)
    result("Parallelism", ARGON_PARALLELISM)
    result("Salt length", "16 bytes")
    result("Hash length", "32 bytes")

    # SHA-256 uses an independent random salt per account.
    sha_results = []

    print("\nCalculating salted SHA-256 hashes...")
    start = time.perf_counter()

    for account in accounts:
        salt = secrets.token_bytes(16)
        password_bytes = account["password"].encode("utf-8")

        digest = hashlib.sha256(salt + password_bytes).hexdigest()
        sha_results.append(digest)

    sha_time = time.perf_counter() - start

    # Argon2id generates a fresh random salt for each hash.
    argon_results = []

    print("Calculating Argon2id hashes...")
    start = time.perf_counter()

    for account in accounts:
        digest = password_hasher.hash(account["password"])
        argon_results.append(digest)

    argon_time = time.perf_counter() - start

    sha_rate = len(accounts) / sha_time if sha_time else 0
    argon_rate = len(accounts) / argon_time if argon_time else 0

    section("Measured results")

    print(f"{'Measurement':<32}{'SHA-256':>18}{'Argon2id':>18}")
    print("-" * WIDTH)

    print(
        f"{'Accounts processed':<32}"
        f"{len(sha_results):>18,}"
        f"{len(argon_results):>18,}"
    )

    print(
        f"{'Total time (seconds)':<32}"
        f"{sha_time:>18.4f}"
        f"{argon_time:>18.4f}"
    )

    print(
        f"{'Hashes per second':<32}"
        f"{sha_rate:>18,.1f}"
        f"{argon_rate:>18,.1f}"
    )

    if sha_time > 0 and argon_time > 0:
        ratio = argon_time / sha_time
        print()
        result("Argon2id / SHA-256 elapsed-time ratio", f"{ratio:,.1f}x")

    section("Project finding")

    print(
        "The same 1,000 project passwords were processed using both "
        "hashing configurations."
    )
    print(
        "The application uses Argon2id with 19 MiB memory cost, "
        "time cost 2, and parallelism 1."
    )
    print(
        "The measured difference shows the additional computation "
        "required by the application's password-hashing configuration."
    )
    print(
        "These timings describe this machine and this run; they are "
        "not universal performance figures."
    )


# ------------------------------------------------------------
# TEST 2: GLOBAL SALT VS UNIQUE PER-USER SALTS
# ------------------------------------------------------------

def count_repeated_hashes(hashes):
    counts = Counter(hashes)

    groups = sum(1 for count in counts.values() if count > 1)
    affected = sum(count for count in counts.values() if count > 1)

    return groups, affected


def test_salt_designs(accounts):
    heading("TEST 2 - SALT DESIGN USING PROJECT ACCOUNTS")

    print(f"Accounts tested: {len(accounts):,}")

    # Scenario A: one salt shared by every account.
    global_salt = secrets.token_bytes(16)
    global_hashes = []

    for account in accounts:
        digest = hashlib.sha256(
            global_salt + account["password"].encode("utf-8")
        ).hexdigest()

        global_hashes.append(digest)

    # Scenario B: an independent salt for every account.
    unique_hashes = []

    for account in accounts:
        individual_salt = secrets.token_bytes(16)

        digest = hashlib.sha256(
            individual_salt + account["password"].encode("utf-8")
        ).hexdigest()

        unique_hashes.append(digest)

    global_groups, global_affected = count_repeated_hashes(global_hashes)
    unique_groups, unique_affected = count_repeated_hashes(unique_hashes)

    section("Actual project dataset results")

    print(f"{'Measurement':<43}{'Global salt':>14}{'Unique salts':>15}")
    print("-" * WIDTH)

    print(
        f"{'Repeated hash groups':<43}"
        f"{global_groups:>14,}"
        f"{unique_groups:>15,}"
    )

    print(
        f"{'Accounts in repeated groups':<43}"
        f"{global_affected:>14,}"
        f"{unique_affected:>15,}"
    )

    # Identify actual duplicate-password accounts.
    password_accounts = defaultdict(list)

    for index, account in enumerate(accounts):
        password_accounts[account["password"]].append(index)

    duplicate_groups = [
        indices
        for indices in password_accounts.values()
        if len(indices) > 1
    ]

    duplicate_account_count = sum(
        len(indices) for indices in duplicate_groups
    )

    section("Actual password reuse")

    result("Duplicate password groups", f"{len(duplicate_groups):,}")
    result("Accounts sharing passwords", f"{duplicate_account_count:,}")

    if duplicate_groups:
        indices = duplicate_groups[0]

        first_index = indices[0]
        second_index = indices[1]

        first = accounts[first_index]
        second = accounts[second_index]

        print("\nExample from the project dataset:")
        result("Account 1", first["username"])
        result("Account 2", second["username"])
        result("Password match", "YES")
        result(
            "Hash match with global salt",
            str(global_hashes[first_index] == global_hashes[second_index])
        )
        result(
            "Hash match with unique salts",
            str(unique_hashes[first_index] == unique_hashes[second_index])
        )

    section("Project finding")

    print(
        f"The project dataset contains {len(accounts) - len(set(a['password'] for a in accounts))} "
        "accounts using passwords that are duplicated elsewhere."
    )
    print(
        f"With one global salt, {global_affected:,} accounts fell into "
        f"{global_groups:,} repeated-hash groups."
    )
    print(
        f"With unique per-user salts, the experiment produced "
        f"{unique_groups:,} repeated-hash groups."
    )
    print(
        "This experiment uses the actual project passwords, but "
        "generates separate demonstration hashes without changing "
        "the application's stored password hashes."
    )


# ------------------------------------------------------------
# TEST 3: ACTUAL DATABASE AND MD5 MIGRATION
# ------------------------------------------------------------

def inspect_database(accounts):
    heading("TEST 3 - ACTUAL DATABASE MIGRATION STATE")

    if not DB_PATH.exists():
        print(f"Database not found: {DB_PATH}")
        return

    # Open the existing project database in read-only mode.
    connection_uri = DB_PATH.as_uri() + "?mode=ro"
    connection = sqlite3.connect(connection_uri, uri=True)
    connection.row_factory = sqlite3.Row

    try:
        columns = connection.execute(
            'PRAGMA table_info("users")'
        ).fetchall()

        column_names = {column["name"] for column in columns}

        required_columns = {
            "username",
            "password_hash",
            "hash_scheme",
            "migration_status"
        }

        if not required_columns.issubset(column_names):
            print("The users table does not contain the expected project columns.")
            print(f"Detected columns: {', '.join(sorted(column_names))}")
            return

        rows = connection.execute(
            """
            SELECT username, password_hash, hash_scheme, migration_status
            FROM users
            """
        ).fetchall()

        dataset_passwords = {
            account["username"]: account["password"]
            for account in accounts
        }

        grouped = connection.execute(
            """
            SELECT hash_scheme, migration_status, COUNT(*) AS account_count
            FROM users
            GROUP BY hash_scheme, migration_status
            ORDER BY hash_scheme, migration_status
            """
        ).fetchall()

        print(f"Database: {DB_PATH.name}")
        print("Connection mode: READ ONLY")
        result("User records inspected", f"{len(rows):,}")

        section("Actual hash scheme and migration status")

        print(f"{'Hash scheme':<20}{'Migration status':<22}{'Accounts':>12}")
        print("-" * WIDTH)

        for item in grouped:
            print(
                f"{str(item['hash_scheme']):<20}"
                f"{str(item['migration_status']):<22}"
                f"{item['account_count']:>12,}"
            )

        md5_rows = [
            row for row in rows
            if str(row["hash_scheme"]).lower() == "md5"
        ]

        argon_rows = [
            row for row in rows
            if str(row["hash_scheme"]).lower() == "argon2id"
        ]

        section("Current project migration totals")

        result("MD5 accounts", f"{len(md5_rows):,}")
        result("Argon2id accounts", f"{len(argon_rows):,}")
        result("Total accounts", f"{len(rows):,}")

        # Find a real pending MD5 account whose password is available
        # in the synthetic ground-truth dataset.
        sample = next(
            (
                row for row in md5_rows
                if row["username"] in dataset_passwords
                and str(row["migration_status"]).lower() == "pending"
            ),
            None
        )

        section("Actual account migration simulation")

        if sample is None:
            print(
                "No pending MD5 account could be matched to the "
                "ground-truth dataset for the in-memory simulation."
            )
        else:
            username = sample["username"]
            password = dataset_passwords[username]
            old_md5 = sample["password_hash"]

            calculated_md5 = hashlib.md5(
                password.encode("utf-8")
            ).hexdigest()

            if calculated_md5.lower() != str(old_md5).lower():
                print(
                    "The selected database MD5 did not match the "
                    "ground-truth password. Simulation skipped."
                )
            else:
                print(f"Actual account selected: {username}")
                result("Current database scheme", sample["hash_scheme"])
                result("Current migration status", sample["migration_status"])
                result("Legacy MD5 verifier matches dataset", "YES")

                # Create a new Argon2id hash in memory only.
                new_argon_hash = password_hasher.hash(password)

                # Correct design: replace the old verifier.
                correct_record = {
                    "password_hash": new_argon_hash,
                    "hash_scheme": "argon2id"
                }

                # Incorrect design: retain the old MD5 verifier.
                incorrect_record = {
                    "password_hash": new_argon_hash,
                    "hash_scheme": "argon2id",
                    "legacy_md5": old_md5
                }

                section("Comparison of migration outcomes")

                print("CORRECT MIGRATION")
                result("Stored scheme", correct_record["hash_scheme"])
                result("Argon2id verifier present", "YES")
                result("Old MD5 verifier retained", "NO")

                print("\nINCORRECT MIGRATION")
                result("Stored scheme", incorrect_record["hash_scheme"])
                result("Argon2id verifier present", "YES")
                result("Old MD5 verifier retained", "YES")

                retained_md5_still_matches = (
                    hashlib.md5(password.encode("utf-8")).hexdigest()
                    == incorrect_record["legacy_md5"]
                )

                result(
                    "Retained MD5 still verifies password",
                    "YES" if retained_md5_still_matches else "NO"
                )

                print(
                    "\nBoth migration outcomes above exist only in memory. "
                    "Neither was written to users.db."
                )

        section("Project finding")

        print(
            f"The actual application database currently contains "
            f"{len(md5_rows):,} MD5 and {len(argon_rows):,} Argon2id accounts."
        )
        print(
            "The migration simulation uses a real pending account and "
            "its corresponding synthetic ground-truth password."
        )
        print(
            "The correct outcome replaces the MD5 verifier. The "
            "incorrect outcome retains a separate copy of that verifier."
        )
        print(
            "The database connection was read-only; no account, hash, "
            "or migration status was changed."
        )

    finally:
        connection.close()


# ------------------------------------------------------------
# MENU
# ------------------------------------------------------------

def main():
    try:
        accounts = load_dataset()
    except (FileNotFoundError, ValueError) as error:
        print(f"\nUnable to load project dataset: {error}")
        return

    print_dataset_summary(accounts)

    while True:
        section("PASSWORD STORAGE TESTS")

        print("1. Hashing performance: SHA-256 vs Argon2id")
        print("2. Global salt vs unique per-user salts")
        print("3. Actual database migration and MD5 retention")
        print("4. Run all tests")
        print("5. Exit")

        choice = input("\nSelect an option (1-5): ").strip()

        try:
            if choice == "1":
                test_hashing_performance(accounts)

            elif choice == "2":
                test_salt_designs(accounts)

            elif choice == "3":
                inspect_database(accounts)

            elif choice == "4":
                test_hashing_performance(accounts)
                test_salt_designs(accounts)
                inspect_database(accounts)

            elif choice == "5":
                print("\nExiting tests.")
                break

            else:
                print("Invalid selection. Choose 1-5.")

        except Exception as error:
            print(f"\nTest could not complete: {error}")


if __name__ == "__main__":
    main()
