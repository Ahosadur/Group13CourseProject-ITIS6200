# Running the Password Migration Project

This guide explains how to set up and run the Group 13 Password Migration Project from a GitHub clone on Windows PowerShell. The commands can be adapted for macOS or Linux, with appropriate changes to virtual-environment activation and paths.

**Important:** The SQLite database and generated password dataset are local files and are not intended to be committed to GitHub. A new user must generate the synthetic dataset and database locally before starting Flask.

## 1. Prerequisites

Install:

- Python 3.10 or newer.
- Git.
- Windows PowerShell or another terminal.
- Hashcat 8.0.0 (only required for offline dictionary-cracking demonstrations).

Check Python and Git:

```powershell
python --version
git --version
```

## 2. Clone the Repository

```powershell
git clone https://github.com/Ahosadur/Group13CourseProject-ITIS6200
cd Password-Migration-Project
```

If the cloned repository directory has a different name, change into the actual directory created by Git.

## 3. Create and Activate a Virtual Environment

From the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation for the current session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

You should see `(.venv)` at the beginning of the terminal prompt.

## 4. Install Dependencies

Install the project's Python dependencies:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

The project dependencies include:

- Flask
- argon2-cffi
- Flask-Limiter
- pytest
- tzdata

`tzdata` supplies IANA timezone data for Python's `zoneinfo` on Windows systems where it is not otherwise available.

Verify the Eastern timezone:

```powershell
python -c "from zoneinfo import ZoneInfo; print(ZoneInfo('America/New_York'))"
```

Expected output:

```text
America/New_York
```

## 5. Generate the Local Synthetic Dataset and SQLite Database

The generated dataset and database are not included in the GitHub repository. Each person cloning the project must generate their own local data before running the application.

The dataset-generation script is located in the `scripts/` directory.

From the project root, with the virtual environment activated, inspect the available script:

```powershell
Get-ChildItem .\scripts\
```

Run the actual dataset-generation script in that directory. For example, if the script is named `generate_users.py`:

```powershell
python .\scripts\generate_users.py
```

Use the actual filename present in the repository if it differs.

The generator should create the local `data/` directory and the files required by the application, including:

```text
data/
├── users.db
└── ground_truth.csv
```

The project uses the following dataset configuration:

| Category | Accounts | Percentage |
|---|---:|---:|
| Common passwords | 500 | 50% |
| Weak variations | 300 | 30% |
| Strong random passwords | 200 | 20% |
| **Total** | **1,000** | **100%** |

The personalization seed is based on Group 13:

`13 mod 4 = 1`

**Important checks:**

- Confirm that the generator uses the Group 13 personalization seed.
- Confirm that 1,000 synthetic accounts are generated with the intended password distribution.
- Confirm that the generated SQLite database contains the schema expected by the current `app.py`.
- Keep `ground_truth.csv` local. It contains synthetic password ground truth and must not be supplied to Hashcat as an attack wordlist.
- Run the generator only when creating a fresh dataset. Re-running it may replace the existing database and reset account migration and testing state.
- Back up any database you want to preserve before generating a new dataset.

## 6. Start the Flask Application

After generating the database, start Flask from the project root:

```powershell
python app.py
```

The local development server should report an address similar to:

```text
http://127.0.0.1:5000
```

Open that address in a browser on the same computer.

The application provides user and administrator interfaces. The administrator dashboard includes migration information, security events, automated security demonstrations, and the offline Hashcat demonstration.

The Flask development server is intended for local coursework demonstrations. Do not expose it directly to the public internet.

## 7. Start the Live Terminal Monitor

`watch_demo.py` monitors newly recorded application security events and account hash-scheme/migration-status changes.

Open a **second** PowerShell window. Change to the project directory and activate the virtual environment:

```powershell
cd "PATH\TO\Password-Migration-Project"
.\.venv\Scripts\Activate.ps1
python watch_demo.py
```

Start the monitor before performing the actions you want it to display. It is designed to show newly recorded events after startup and may not replay earlier history.

The monitor watches the following database tables when available:

- `live_security_events`
- `demo_events`
- `migration_events`
- `security_events`
- `auth_attempts`

It also detects changes to account hash schemes and migration statuses.

The monitor displays approved event metadata and does not query or display password hashes, plaintext passwords, session secrets, or CSRF tokens.

**Important:** The monitor currently reads events recorded in the application's SQLite database. Standalone terminal demonstrations do not automatically appear in this monitor unless they explicitly write compatible event records.

Keep Flask running in the first terminal and the monitor running in the second terminal. Use `Ctrl+C` to stop each process.

## 8. Run the Password-Storage Design Demonstration

The standalone password-storage design demonstration is:

`password_design_demo.py`

From the project root, with the virtual environment activated:

```powershell
python password_design_demo.py
```

The interactive menu provides three demonstrations:

1. **Salted SHA-256 vs. Argon2id:** Compares hashing time and computational cost using the synthetic project dataset.
2. **Global Salt vs. Unique Per-User Salts:** Demonstrates how salt selection affects the ability to identify accounts with matching passwords.
3. **Inspect Actual Database and MD5 Retention:** Performs read-only inspection of the application database and demonstrates the security implications of retaining legacy MD5 hashes after migration.

The script can also run all demonstrations together.

**Database safety:** This script reads the application's database but does not modify user records or perform migrations. Its migration comparison is performed in memory.

## 9. Run the Lockout and Denial-of-Service Demonstration

The standalone lockout demonstration is:

`password_lockout_demo.py`

Run:

```powershell
python password_lockout_demo.py
```

The interactive menu provides:

1. **Strict Account Lockout:** Demonstrates how repeated incorrect password attempts can lock an account and deny access to its legitimate user.
2. **Temporary Account Lockout:** Demonstrates a temporary restriction and successful login after the restriction expires.
3. **Application Account/IP Rate Limiting:** Compares account-based and source-IP-based throttling using the application's configured thresholds.
4. **Run All Tests:** Runs the complete demonstration.

The demonstration uses the synthetic ground-truth dataset and does not modify the application's `users.db`.

**Interpretation:** These are controlled simulations, not real external attacks against the Flask application. They illustrate how strict account lockout can be abused to cause denial of service and how temporary restrictions and IP-based throttling offer alternative protections.

## 10. Run the Offline Dictionary Attack Demonstration (Hashcat)

The offline dictionary attack demonstration is available through:

- The standalone terminal script: `hashcat_demo/password_hash_demo.py`
- The administrator dashboard in the Flask application.

### Hashcat Setup

Keep the extracted Hashcat distribution folder named:

`hashcat-8.0.0`

in the project root, alongside `app.py`.

The executable must be located at:

```text
hashcat-8.0.0/hashcat.exe
```

The project also requires:

- The `hashcat_demo/` directory.
- `data/seclists.txt` as the candidate wordlist.
- The Python dependencies installed from `requirements.txt`.

Do not move or rename these folders without updating the corresponding paths in the demonstration script.

### Standalone Terminal Demonstration

From the project root:

```powershell
python .\hashcat_demo\password_hash_demo.py
```

The interactive menu allows you to:

1. Generate a fresh sample of 200 synthetic accounts.
2. Run the MD5 dictionary attack.
3. Run the Argon2id dictionary attack.
4. View side-by-side results.
5. View examples of recovered passwords.

The experiment uses the same selected accounts, corresponding MD5 and Argon2id hashes, and candidate wordlist for both attacks. The Argon2id attack has a 120-second runtime limit.

### Administrator Dashboard Demonstration

Alternatively:

1. Start Flask using `python app.py`.
2. Open the application in your browser.
3. Log in to the administrator interface.
4. Locate the offline Hashcat demonstration.
5. Generate a fresh sample.
6. Run the MD5 and Argon2id attacks.
7. Observe attack progress and final results.
8. View the comparison and recovered-password examples.

The dashboard provides sample generation, attack controls, live progress, result summaries, and comparison functionality.

**Important:** The offline experiment is separate from the main application database. It does not modify the application's user accounts. The ground-truth file is used to prepare the synthetic experiment and must not be supplied to Hashcat as its candidate wordlist.

If the Argon2id attack reaches its runtime limit before processing all hashes, do not describe the remaining hashes as uncrackable. The result demonstrates the additional computational cost of Argon2id.

## 11. Suggested Application Demonstration Sequence

Use only generated synthetic accounts.

1. Open the application and confirm that the login page loads.
2. Submit an incorrect password and observe the failed-login event.
3. Log in with a valid legacy account and verify that it migrates to Argon2id.
4. Log out and log in again to demonstrate direct Argon2id verification.
5. Use a separate test account to demonstrate progressive delays and account throttling.
6. Use multiple synthetic accounts from the same local source IP to demonstrate IP throttling, subject to the configured limits.
7. Use browser Developer Tools to submit a request without a valid CSRF token and observe the rejection.
8. Run the administrator's automated security tests and inspect their results separately from manual browser activity.
9. Run the password-storage design demonstration.
10. Run the lockout/DoS demonstration.
11. Run the Argon2id concurrency-capacity check.
12. Run the Hashcat offline dictionary attack demonstration.

Avoid repeatedly testing against an account needed for a later demonstration. Rate-limit state may persist in the database until its configured time window expires.

## 12. Run Tests

If the repository includes pytest test files, run:

```powershell
pytest
```

Some tests may require a dedicated test database or environment variables. Follow the test-specific instructions in the repository.

Do not run destructive tests against the only copy of your demonstration database.

The administrator dashboard's automated security demonstration checks are separate from pytest. Record their results separately rather than describing them as pytest results.

## 13. Project Directory Structure

A typical local project contains:

```text
Password-Migration-Project/
├── app.py
├── app_old_latest.py
├── watch_demo.py
├── password_design_demo.py
├── password_lockout_demo.py
├── clear_event_history.py
├── requirements.txt
├── README.md
├── RUNNING_THE_PROJECT.md
├── PROJECT_STATUS.md
├── hashcat-8.0.0/
│   └── hashcat.exe
├── hashcat_demo/
│   └── password_hash_demo.py
├── scripts/
│   └── user-generation script
├── data/
│   ├── users.db
│   ├── ground_truth.csv
│   └── seclists.txt
└── backups/
```

The `.venv/` directory is created locally during setup and is not included in the repository.

The exact repository layout may evolve as the project changes.

## 14. GitHub Publishing Checklist

Before pushing the project:

- [ ] Do not commit `.venv/`.
- [ ] Do not commit `__pycache__/` or `.pytest_cache/`.
- [ ] Do not commit generated secret keys, real credentials, or `.env` files.
- [ ] Do not commit `data/users.db` if each clone is expected to generate its own database.
- [ ] Do not commit `data/ground_truth.csv`; keep it local and separate from cracking inputs.
- [ ] Do not include real user data or real passwords.
- [ ] Commit the dataset-generation script and any database-initialization scripts required to recreate the local environment.
- [ ] Include `requirements.txt`, `README.md`, `RUNNING_THE_PROJECT.md`, and `PROJECT_STATUS.md`.
- [ ] Verify that the Hashcat executable and distribution are available locally if the offline attack demonstration is required.
- [ ] Verify the complete setup from a clean clone on a machine that does not already have the database.

A typical `.gitignore` should include:

```gitignore
.venv/
__pycache__/
*.py[cod]
.pytest_cache/
.env
*.log
.DS_Store

data/
backups/
```

The `data/` rule keeps the generated database, ground truth, wordlists, and other local dataset artifacts out of Git. If the project needs to publish a safe, non-sensitive sample input file, explicitly allowlist that file rather than committing the full data directory.

Review the repository for generated Hashcat samples, potfiles, recovered-password outputs, and other experiment artifacts before publishing.

## 15. Important Security and Academic Scope

This is an educational prototype, not a production authentication service. The Flask development server is intended for local demonstrations. Do not expose it directly to the public internet or use it to store real passwords.

MD5 is retained only to represent the legacy system and should not be used for new password storage.

All demonstrations use synthetic accounts and passwords in a controlled academic environment.

The project demonstrates:

- Rehash-on-next-login migration from legacy MD5 to Argon2id.
- The importance of unique per-user salts.
- Why fast general-purpose hashing algorithms are unsuitable for password storage.
- The security risk of retaining legacy MD5 hashes after migration.
- The computational difference between MD5 and Argon2id during offline dictionary attacks.
- How strict account lockout can be abused for denial of service.
- How temporary restrictions and account/IP throttling can reduce certain authentication attacks.
- Why Argon2id verification needs concurrency-capacity protection.

The offline cracking experiment has a fixed runtime limit, and the lockout demonstrations are controlled simulations rather than real external attacks.

**Setup guide status:** This guide documents the local setup, application startup, terminal monitoring, standalone password-design and lockout demonstrations, and the standalone/dashboard Hashcat experiment. Verify the actual dataset-generation script filename and clean-clone setup before publishing the guide.
