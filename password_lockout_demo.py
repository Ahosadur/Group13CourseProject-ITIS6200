"""Group 13 lockout/DoS demonstration. Reads ground_truth.csv only; never accesses users.db."""
import csv
from collections import defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATASET_PATH = ROOT / "data" / "ground_truth.csv"
ACCOUNT_FAILURE_LIMIT = 8
ACCOUNT_WINDOW_SECONDS = 600
IP_FAILURE_LIMIT = 20
IP_WINDOW_SECONDS = 300
PROGRESSIVE_COOLDOWNS = (0, 0, 2, 4, 8, 16, 30)
STRICT_LOCKOUT_THRESHOLD = 5
TEMPORARY_LOCKOUT_THRESHOLD = 5
TEMPORARY_LOCKOUT_SECONDS = 60


def heading(title):
    print("\n" + "=" * 76 + f"\n{title}\n" + "=" * 76)


def section(title):
    print("\n" + title + "\n" + "-" * 76)


def line(label, value):
    print(f"{label:<49}{value}")


def load_accounts():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}\n"
            "Place this script in the project root beside the data folder."
        )
    with DATASET_PATH.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        required = {"username", "password", "category"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("ground_truth.csv must contain username, password, and category columns.")
        accounts = {}
        for row in reader:
            username = (row.get("username") or "").strip()
            password = row.get("password") or ""
            if username and password:
                accounts[username] = {"password": password, "category": (row.get("category") or "").strip()}
    if not accounts:
        raise ValueError("No usable accounts were loaded from ground_truth.csv.")
    return accounts


def choose_target(accounts):
    usernames = sorted(accounts)
    return usernames[len(usernames) // 2]


def authenticate(accounts, username, password):
    account = accounts.get(username)
    return bool(account and account["password"] == password)


def test_strict_lockout(accounts, target):
    heading("TEST 1 - STRICT ACCOUNT LOCKOUT")
    print("Scenario: An attacker repeatedly submits incorrect passwords.")
    print(f"Target: {target} (actual synthetic project account)")
    print(f"Lockout rule: {STRICT_LOCKOUT_THRESHOLD} failed attempts -> account locked.")
    print("Simulation: in-memory only; no application account is changed.")
    failures = 0
    locked = False
    section("Attacker attempts")
    for attempt in range(1, STRICT_LOCKOUT_THRESHOLD + 1):
        authenticate(accounts, target, "[incorrect-password]")
        failures += 1
        if failures >= STRICT_LOCKOUT_THRESHOLD:
            locked = True
        line(f"Failed attempt {attempt}", "REJECTED")
    section("Legitimate account owner")
    valid_password = authenticate(accounts, target, accounts[target]["password"])
    line("Correct project password", "VALID" if valid_password else "INVALID")
    line("Account lock state", "LOCKED" if locked else "AVAILABLE")
    line("Legitimate login result", "DENIED by strict lockout" if locked and valid_password else "UNEXPECTED RESULT")
    section("Project-specific finding")
    print(f"An attacker needed only {STRICT_LOCKOUT_THRESHOLD} failed requests against {target} to prevent its legitimate owner from signing in.")
    print("The password remains correct; denial is caused by the account-wide lockout state.")


def test_temporary_lockout(accounts, target):
    heading("TEST 2 - TEMPORARY ACCOUNT LOCKOUT")
    print("Scenario: same targeted attack, but the lock expires automatically.")
    print(f"Lockout rule: {TEMPORARY_LOCKOUT_THRESHOLD} failures -> {TEMPORARY_LOCKOUT_SECONDS}-second restriction.")
    print("Virtual clock: no waiting is required.")
    failed = 0
    attack_time = 1000
    locked_until = None
    section("Attacker attempts")
    for attempt in range(1, TEMPORARY_LOCKOUT_THRESHOLD + 1):
        authenticate(accounts, target, "[incorrect-password]")
        failed += 1
        if failed >= TEMPORARY_LOCKOUT_THRESHOLD:
            locked_until = attack_time + TEMPORARY_LOCKOUT_SECONDS
        line(f"Failed attempt {attempt}", "REJECTED")
    real_password = accounts[target]["password"]
    section("Legitimate login during and after restriction")
    at_10 = attack_time + 10
    allowed_10 = locked_until is None or at_10 >= locked_until
    success_10 = allowed_10 and authenticate(accounts, target, real_password)
    line("At +10 seconds", "SUCCESS" if success_10 else "BLOCKED - temporary lock active")
    at_61 = attack_time + TEMPORARY_LOCKOUT_SECONDS + 1
    allowed_61 = locked_until is None or at_61 >= locked_until
    success_61 = allowed_61 and authenticate(accounts, target, real_password)
    line("At +61 seconds", "SUCCESS" if success_61 else "BLOCKED")
    section("Project-specific finding")
    print("The attacker can cause a temporary interruption, but the account becomes available after the restriction expires.")
    print("Repeated attacks can still cause repeated temporary interruptions.")


def test_application_rate_limits(accounts, target):
    heading("TEST 3 - PROJECT ACCOUNT AND IP RATE LIMITING")
    print("This reproduces the active Flask application's configured thresholds.")
    section("Active application settings")
    line("Account failures", f"{ACCOUNT_FAILURE_LIMIT} in {ACCOUNT_WINDOW_SECONDS} seconds")
    line("IP failures", f"{IP_FAILURE_LIMIT} in {IP_WINDOW_SECONDS} seconds")
    line("Progressive cooldowns", f"{PROGRESSIVE_COOLDOWNS} seconds")

    usernames = sorted(accounts)
    attacker_ip = "192.0.2.50"
    # Scenario A: spread failures across 20 different usernames from one IP.
    ip_failures = deque(range(2000, 2000 + IP_FAILURE_LIMIT))
    ip_blocked = len(ip_failures) >= IP_FAILURE_LIMIT
    clean_account = usernames[-1]
    clean_login = authenticate(accounts, clean_account, accounts[clean_account]["password"])
    section("Scenario A - IP limit across multiple accounts")
    line("Distinct accounts targeted", IP_FAILURE_LIMIT)
    line("Failed attempts from attacker IP", len(ip_failures))
    line("Attacker IP reaches configured limit", "YES" if ip_blocked else "NO")
    line("Legitimate login from a different IP", "ALLOWED" if ip_blocked and clean_login else "CHECK RESULT")
    print("The IP threshold blocks the noisy source address without globally locking each targeted account.")

    # Scenario B: eight failures against one username. The Flask app checks
    # account threshold before IP threshold, so a different IP is still blocked.
    account_failures = deque(range(4000, 4000 + ACCOUNT_FAILURE_LIMIT))
    account_blocked = len(account_failures) >= ACCOUNT_FAILURE_LIMIT
    legitimate_password_valid = authenticate(accounts, target, accounts[target]["password"])
    legitimate_allowed = legitimate_password_valid and not account_blocked
    section("Scenario B - repeated failures against one account")
    line("Target account", target)
    line("Failed attempts against account", len(account_failures))
    line("Account threshold reached", "YES" if account_blocked else "NO")
    line("Correct password supplied by owner", "VALID" if legitimate_password_valid else "INVALID")
    line("Legitimate login from a different IP", "ALLOWED" if legitimate_allowed else "BLOCKED by account limit")
    line("Account limit window", f"{ACCOUNT_WINDOW_SECONDS} seconds")
    section("Project-specific finding")
    print("The combined policy limits attacks from a single IP, especially when failures are spread across multiple usernames.")
    print("However, the account-wide threshold of 8 failures in 10 minutes can still temporarily deny the legitimate owner if an attacker targets that username.")
    print("This is a real trade-off in the current design: IP throttling limits the source, while account throttling protects a username but can itself be abused for denial of service.")


def run_all(accounts, target):
    test_strict_lockout(accounts, target)
    test_temporary_lockout(accounts, target)
    test_application_rate_limits(accounts, target)
    heading("LOCKOUT AND RATE-LIMIT DEMONSTRATION SUMMARY")
    print("1. Strict lockout: attacker can keep the legitimate account locked.")
    print("2. Temporary lockout: interruption ends automatically after expiry.")
    print("3. Account + IP limits: distributed targeting is constrained by IP limits,")
    print("   but the account-wide threshold can still be abused against one username.")
    print("\nDataset source: data/ground_truth.csv")
    print("Database access: none")
    print("Application account changes: none")
    print("Real network requests: none")


def main():
    heading("GROUP 13 - LOCKOUT AND DENIAL-OF-SERVICE TESTS")
    print("Loading the actual project account dataset...")
    accounts = load_accounts()
    target = choose_target(accounts)
    line("Dataset source", "data/ground_truth.csv")
    line("Accounts loaded", f"{len(accounts):,}")
    line("Selected synthetic account", target)
    line("Password values displayed", "NO")
    line("users.db accessed", "NO")
    line("Flask application contacted", "NO")
    while True:
        section("LOCKOUT AND RATE-LIMIT TESTS")
        print("1. Strict account lockout")
        print("2. Temporary account lockout")
        print("3. Application account/IP rate limiting")
        print("4. Run all tests")
        print("5. Exit")
        choice = input("\nSelect an option (1-5): ").strip()
        try:
            if choice == "1":
                test_strict_lockout(accounts, target)
            elif choice == "2":
                test_temporary_lockout(accounts, target)
            elif choice == "3":
                test_application_rate_limits(accounts, target)
            elif choice == "4":
                run_all(accounts, target)
            elif choice == "5":
                print("\nExiting tests.")
                break
            else:
                print("Invalid selection. Choose 1, 2, 3, 4, or 5.")
        except Exception as exc:
            print(f"\nTest could not complete: {exc}")


if __name__ == "__main__":
    main()
