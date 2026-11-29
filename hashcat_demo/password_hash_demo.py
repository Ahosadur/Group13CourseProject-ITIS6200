"""
Password Migration - Offline Dictionary Attack Demo

Run from project root:
    python hashcat_demo/password_hash_demo.py

Each launch:
- Selects a fresh random sample of 200 unique-password accounts.
- Creates paired MD5 and individually salted Argon2id hashes.
- Clears old experiment potfiles.
- Opens the interactive demonstration menu.

Expected layout:
    Password-Migration-Project/
        hashcat-8.0.0/hashcat.exe
        data/ground_truth.csv
        data/seclists.txt
        hashcat_demo/password_hash_demo.py

The application's users.db is never read or modified.
"""

import csv
import hashlib
import re
import subprocess
import time
from pathlib import Path

from argon2 import PasswordHasher


# ------------------------------- Configuration ------------------------------

DEMO_DIR = Path(__file__).resolve().parent
ROOT = DEMO_DIR.parent
DATA = ROOT / "data"

GROUND_TRUTH = DATA / "ground_truth.csv"
WORDLIST = DATA / "seclists.txt"
HASHCAT_EXE = ROOT / "hashcat-8.0.0" / "hashcat.exe"

MD5_HASHES = DEMO_DIR / "md5_hashes.txt"
ARGON_HASHES = DEMO_DIR / "argon2id_hashes.txt"
REFERENCE_CSV = DEMO_DIR / "sample_reference.csv"
MD5_POTFILE = DEMO_DIR / "md5.potfile"
ARGON_POTFILE = DEMO_DIR / "argon2id.potfile"

TARGETS = {
    "common": 100,
    "weak_variation": 60,
    "strong": 40,
}

ARGON_RUNTIME_SECONDS = 120
WORDLIST_COUNT = 0

hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
)


# ------------------------------ Sample creation -----------------------------

def choose_unique_accounts(accounts, category, count, used_passwords):
    candidates = [a for a in accounts if a["category"] == category]

    # Shuffle candidates using OS-backed randomness for a fresh sample.
    import secrets
    candidates.sort(key=lambda _: secrets.randbits(64))

    chosen = []
    for account in candidates:
        password = account["password"]
        if password in used_passwords:
            continue
        chosen.append(account)
        used_passwords.add(password)
        if len(chosen) == count:
            break

    if len(chosen) != count:
        raise ValueError(
            f"Needed {count} unique passwords in {category}, found {len(chosen)}."
        )
    return chosen


def generate_experiment():
    global WORDLIST_COUNT

    for label, path in (
        ("ground_truth.csv", GROUND_TRUTH),
        ("seclists.txt", WORDLIST),
    ):
        if not path.is_file():
            raise FileNotFoundError(f"Missing {label}: {path}")

    with GROUND_TRUTH.open("r", newline="", encoding="utf-8") as file:
        accounts = list(csv.DictReader(file))

    selected = []
    used_passwords = set()

    for category, count in TARGETS.items():
        selected.extend(
            choose_unique_accounts(accounts, category, count, used_passwords)
        )

    # Shuffle the combined sample as well.
    import secrets
    selected.sort(key=lambda _: secrets.randbits(64))

    # One distinct plaintext per selected account makes both files 200 hashes.
    md5_hashes = [
        hashlib.md5(row["password"].encode("utf-8")).hexdigest()
        for row in selected
    ]
    argon_hashes = [hasher.hash(row["password"]) for row in selected]

    DEMO_DIR.mkdir(exist_ok=True)
    MD5_HASHES.write_text("\n".join(md5_hashes) + "\n", encoding="utf-8")
    ARGON_HASHES.write_text("\n".join(argon_hashes) + "\n", encoding="utf-8")

    with REFERENCE_CSV.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=["username", "password", "category"]
        )
        writer.writeheader()
        writer.writerows(selected)

    # New sample = new experiment. Never mix recovered hashes across samples.
    for potfile in (MD5_POTFILE, ARGON_POTFILE):
        if potfile.exists():
            potfile.unlink()

    with WORDLIST.open("r", encoding="utf-8", errors="replace") as file:
        WORDLIST_COUNT = sum(1 for line in file if line.rstrip("\r\n"))

    print("\n" + "=" * 72)
    print("NEW EXPERIMENT READY")
    print("=" * 72)
    print("Fresh random accounts selected: 200")
    print("Category split: 100 common | 60 weak variations | 40 strong")
    print("Unique plaintext passwords: 200")
    print("MD5 hashes generated: 200")
    print("Argon2id hashes generated: 200 (unique salt per account)")
    print(f"Dictionary candidates: {WORDLIST_COUNT:,}")
    print("Old potfiles cleared. Application database left untouched.")


# ------------------------------- Hashcat runner ------------------------------

def potfile_count(path):
    if not path.is_file():
        return 0
    found = set()
    with path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.rstrip("\r\n")
            if ":" in line:
                found.add(line.split(":", 1)[0])
    return len(found)


def run_hashcat(label, mode, hash_file, potfile, runtime=None):
    if not HASHCAT_EXE.is_file():
        print(f"\nHashcat not found: {HASHCAT_EXE}")
        return
    if not hash_file.is_file() or not WORDLIST.is_file():
        print("\nHash file or wordlist is missing. Restart the demo to regenerate.")
        return

    command = [
        str(HASHCAT_EXE),
        "-m", str(mode),
        "-a", "0",
        str(hash_file),
        str(WORDLIST),
        "--potfile-path", str(potfile),
        "--session", f"{label.lower()}_presentation",
        "--status",
        "--status-timer", "5",
    ]
    if runtime is not None:
        command.append(f"--runtime={runtime}")

    print("\n" + "=" * 72)
    print(f"{label.upper()} OFFLINE DICTIONARY ATTACK")
    print("=" * 72)
    print(f"Hash set: {hash_file.name} (200 hashes)")
    print(f"Wordlist: {WORDLIST.name} ({WORDLIST_COUNT:,} candidates)")
    if runtime:
        print(f"Time limit: {runtime} seconds")
    else:
        print("Time limit: none; Hashcat will exhaust the wordlist.")
    print("\nLive progress (recovered / progress / speed / status):")
    print("-" * 72)

    # stdin=DEVNULL disables Hashcat's interactive single-key prompt.
    # Output is filtered to a compact live dashboard rather than flooding
    # the terminal with every recovered hash and every startup diagnostic.
    started = time.perf_counter()
    latest = {
        "Status": "Starting",
        "Recovered": "0/200",
        "Progress": "0",
        "Speed": "-",
    }
    patterns = {
        "Status": re.compile(r"Status\.+:\s*(.+)"),
        "Recovered": re.compile(r"Recovered\.+:\s*(.+)"),
        "Progress": re.compile(r"Progress\.+:\s*(.+)"),
        "Speed": re.compile(r"Speed\.#\d+\.+:\s*(.+)"),
    }

    try:
        process = subprocess.Popen(
            command,
            cwd=str(HASHCAT_EXE.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        for line in process.stdout:
            changed = False
            for key, pattern in patterns.items():
                match = pattern.search(line)
                if match:
                    latest[key] = match.group(1).strip()
                    changed = True

            if changed:
                elapsed = time.perf_counter() - started
                status = latest["Status"][:20]
                recovered = latest["Recovered"].split(" Digests")[0]
                progress = latest["Progress"].split()[0]
                speed = latest["Speed"].split("@")[0].strip()
                print(
                    f"\r{elapsed:6.0f}s | {recovered:<18} | "
                    f"{progress:<24} | {speed:<22} | {status:<20}",
                    end="",
                    flush=True,
                )

        return_code = process.wait()

    except KeyboardInterrupt:
        print("\n\nStopping the Hashcat process...")
        process.terminate()
        process.wait()
        return
    except OSError as error:
        print(f"\nCould not start Hashcat: {error}")
        return

    elapsed = time.perf_counter() - started
    recovered = potfile_count(potfile)

    print("\n\n" + "-" * 72)
    print(f"{label.upper()} ATTACK FINISHED")
    print("-" * 72)
    print(f"Elapsed time:       {elapsed:.1f} seconds")
    print(f"Recovered hashes:   {recovered}/200 ({recovered / 2:.1f}%)")
    print(f"Hashcat status:     {latest['Status']}")
    print(f"Last progress:      {latest['Progress']}")
    print(f"Last reported rate: {latest['Speed']}")
    if return_code == 0:
        print("Process result:     completed")
    elif return_code == 1:
        print("Process result:     wordlist exhausted")
    elif return_code == 4:
        print("Process result:     runtime limit reached")
    else:
        print(f"Process exit code:  {return_code}")
    print(f"Recovered entries saved in: {potfile.name}")
    print("\nNote: Recovered means the candidate was present in the wordlist.")


# -------------------------- Dashboard attack support -------------------------

import threading
import queue


dashboard_lock = threading.Lock()

dashboard_state = {
    "running": False,
    "attack": None,
    "status": "Not started",
    "recovered": 0,
    "progress": "0/0",
    "speed": "-",
    "elapsed": 0,
    "error": None,
    "results": {},
}


def dashboard_generate():
    """Generate a fresh experiment for the admin dashboard."""
    with dashboard_lock:
        if dashboard_state["running"]:
            raise RuntimeError("An attack is currently running.")

    generate_experiment()

    with dashboard_lock:
        dashboard_state.update({
            "running": False,
            "attack": None,
            "status": "Sample generated. Ready.",
            "recovered": 0,
            "progress": "0/0",
            "speed": "-",
            "elapsed": 0,
            "error": None,
            "results": {},
        })

    return {
        "accounts": 200,
        "common": 100,
        "weak_variations": 60,
        "strong": 40,
        "wordlist_candidates": WORDLIST_COUNT,
    }


def dashboard_attack_worker(label):
    """Run Hashcat in a background thread and retain its progress."""
    if label == "MD5":
        mode, hash_file, potfile, runtime = (
            0, MD5_HASHES, MD5_POTFILE, None
        )
    elif label == "Argon2id":
        mode, hash_file, potfile, runtime = (
            34000, ARGON_HASHES, ARGON_POTFILE,
            ARGON_RUNTIME_SECONDS
        )
    else:
        return

    started = time.perf_counter()

    command = [
        str(HASHCAT_EXE),
        "-m", str(mode),
        "-a", "0",
        str(hash_file),
        str(WORDLIST),
        "--potfile-path", str(potfile),
        "--session", f"{label.lower()}_dashboard",
        "--status",
        "--status-timer", "1",
    ]

    if runtime is not None:
        command.append(f"--runtime={runtime}")

    patterns = {
        "Status": re.compile(r"Status\.+:\s*(.+)"),
        "Recovered": re.compile(r"Recovered\.+:\s*(.+)"),
        "Progress": re.compile(r"Progress\.+:\s*(.+)"),
        "Speed": re.compile(r"Speed\.#\d+\.+:\s*(.+)"),
    }

    try:
        if not HASHCAT_EXE.is_file():
            raise FileNotFoundError(f"Hashcat not found: {HASHCAT_EXE}")

        process = subprocess.Popen(
            command,
            cwd=str(HASHCAT_EXE.parent),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        for line in process.stdout:
            updates = {}

            for key, pattern in patterns.items():
                match = pattern.search(line)
                if match:
                    updates[key] = match.group(1).strip()

            if updates:
                with dashboard_lock:
                    if "Status" in updates:
                        dashboard_state["status"] = updates["Status"]

                    if "Recovered" in updates:
                        value = updates["Recovered"].split(" Digests")[0]
                        try:
                            dashboard_state["recovered"] = int(
                                value.split("/")[0]
                            )
                        except (ValueError, IndexError):
                            pass

                    if "Progress" in updates:
                        dashboard_state["progress"] = updates["Progress"]

                    if "Speed" in updates:
                        dashboard_state["speed"] = updates["Speed"]

                    dashboard_state["elapsed"] = round(
                        time.perf_counter() - started, 1
                    )

        return_code = process.wait()
        elapsed = round(time.perf_counter() - started, 1)
        recovered = potfile_count(potfile)

        result = {
            "recovered": recovered,
            "total": 200,
            "percentage": round(recovered / 2, 1),
            "elapsed": elapsed,
            "status": dashboard_state["status"],
            "progress": dashboard_state["progress"],
            "speed": dashboard_state["speed"],
            "exit_code": return_code,
        }

        with dashboard_lock:
            dashboard_state["results"][label] = result
            dashboard_state["recovered"] = recovered
            dashboard_state["elapsed"] = elapsed
            dashboard_state["running"] = False
            dashboard_state["status"] = result["status"]

    except Exception as error:
        with dashboard_lock:
            dashboard_state["running"] = False
            dashboard_state["status"] = "Error"
            dashboard_state["error"] = str(error)


def dashboard_start_attack(label):
    """Start one attack without blocking the Flask request."""
    with dashboard_lock:
        if dashboard_state["running"]:
            raise RuntimeError("Another attack is already running.")

        if not MD5_HASHES.is_file() or not ARGON_HASHES.is_file():
            raise FileNotFoundError("Generate a sample before running an attack.")

        dashboard_state.update({
            "running": True,
            "attack": label,
            "status": "Starting Hashcat",
            "recovered": 0,
            "progress": "0/0",
            "speed": "-",
            "elapsed": 0,
            "error": None,
        })

    thread = threading.Thread(
        target=dashboard_attack_worker,
        args=(label,),
        daemon=True,
    )
    thread.start()


def dashboard_get_state():
    """Return a safe copy of current dashboard results."""
    with dashboard_lock:
        return {
            **dashboard_state,
            "results": dict(dashboard_state["results"]),
        }


def dashboard_get_examples():
    """Return up to eight recovered password examples per algorithm."""
    examples = {}

    for label, path in (
        ("MD5", MD5_POTFILE),
        ("Argon2id", ARGON_POTFILE),
    ):
        values = []

        if path.is_file():
            with path.open(
                "r", encoding="utf-8", errors="replace"
            ) as file:
                for line in file:
                    line = line.rstrip("\r\n")
                    if ":" in line:
                        _, password = line.split(":", 1)
                        values.append(password)
                        if len(values) == 8:
                            break

        examples[label] = values

    return examples


def dashboard_get_comparison():
    md5_count = potfile_count(MD5_POTFILE)
    argon_count = potfile_count(ARGON_POTFILE)

    return {
        "hashes_generated": 200,
        "wordlist_candidates": WORDLIST_COUNT,
        "MD5": {
            "recovered": md5_count,
            "percentage": round(md5_count / 2, 1),
        },
        "Argon2id": {
            "recovered": argon_count,
            "percentage": round(argon_count / 2, 1),
        },
    }


# ------------------------------ Results / menu -------------------------------

def show_comparison():
    md5_count = potfile_count(MD5_POTFILE)
    argon_count = potfile_count(ARGON_POTFILE)

    print("\n" + "=" * 72)
    print("CURRENT EXPERIMENT - SIDE-BY-SIDE RESULTS")
    print("=" * 72)
    print(f"{'Measurement':<30}{'MD5':>16}{'Argon2id':>20}")
    print("-" * 72)
    print(f"{'Hashes generated':<30}{200:>16}{200:>20}")
    print(
        f"{'Passwords recovered':<30}"
        f"{f'{md5_count}/200':>16}{f'{argon_count}/200':>20}"
    )
    print(
        f"{'Recovery rate':<30}"
        f"{f'{md5_count / 2:.1f}%':>16}{f'{argon_count / 2:.1f}%':>20}"
    )
    print(f"{'Wordlist candidates':<30}{WORDLIST_COUNT:>16,}{WORDLIST_COUNT:>20,}")
    print("-" * 72)
    print("MD5 tests the candidate list very quickly.")
    print("Argon2id makes each password guess much more expensive.")
    print("\nImportant: MD5 can finish the entire wordlist and still recover")
    print("only a subset of hashes. Passwords absent from the wordlist cannot")
    print("be recovered by this dictionary attack.")
    print("Run both attacks on this sample before comparing recovery totals.")


def show_examples():
    print("\n" + "=" * 72)
    print("EXAMPLES OF RECOVERED PASSWORDS")
    print("=" * 72)

    for label, path in (
        ("MD5", MD5_POTFILE),
        ("Argon2id", ARGON_POTFILE),
    ):
        print(f"\n{label}:")
        if not path.is_file():
            print("  Attack has not been run yet.")
            continue

        shown = 0
        with path.open("r", encoding="utf-8", errors="replace") as file:
            for line in file:
                line = line.rstrip("\r\n")
                if ":" in line:
                    _, password = line.split(":", 1)
                    print(f"  {password}")
                    shown += 1
                    if shown == 8:
                        break
        if shown == 0:
            print("  No passwords recovered yet.")


def main():
    try:
        generate_experiment()
    except (OSError, ValueError, KeyError) as error:
        print(f"\nCould not prepare the experiment: {error}")
        return

    while True:
        print("\n" + "=" * 72)
        print("PASSWORD STORAGE - OFFLINE ATTACK DEMONSTRATION")
        print("=" * 72)
        print("Current sample: 200 newly selected accounts")
        print("1. Run MD5 attack (fast; exhausts the wordlist)")
        print("2. Run Argon2id attack (120-second time limit)")
        print("3. Show side-by-side results")
        print("4. Show recovered password examples")
        print("5. Exit")

        choice = input("\nChoose 1-5: ").strip()

        if choice == "1":
            run_hashcat("MD5", 0, MD5_HASHES, MD5_POTFILE)
        elif choice == "2":
            run_hashcat(
                "Argon2id", 34000, ARGON_HASHES, ARGON_POTFILE,
                runtime=ARGON_RUNTIME_SECONDS,
            )
        elif choice == "3":
            show_comparison()
        elif choice == "4":
            show_examples()
        elif choice == "5":
            print("\nDemo ended. data/users.db was not modified.")
            break
        else:
            print("Invalid selection. Enter a number from 1 to 5.")


if __name__ == "__main__":
    main()
