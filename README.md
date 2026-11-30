# Password Storage Migration Design

**Group 13 – Password Migration Project**

## Project Overview

This project demonstrates the migration of a legacy password-storage system that uses unsalted MD5 hashes to a more secure Argon2id password-hashing system.

The application uses a **rehash-on-next-login** approach. Existing users do not need to reset their passwords immediately: when a user successfully authenticates with the legacy password, the application hashes the submitted password with Argon2id and replaces the legacy MD5 hash.

The project also provides a controlled environment for demonstrating authentication protections, monitoring security events, comparing password-storage designs, and evaluating the offline-cracking resistance of MD5 and Argon2id.

## Technology Stack

- Python
- Flask
- SQLite
- MD5 (legacy demonstration only)
- Argon2id (`argon2-cffi`)
- Hashcat (offline cracking demonstrations)
- Flask-Limiter (dependency for rate-limiting functionality)
- pytest (testing)
- HTML, CSS, and JavaScript for the web interface

## Group Personalization and Synthetic Dataset

- **Group number:** 13
- **Personalization calculation:** 13 mod 4 = 1
- **Dataset size:** 1,000 synthetic user accounts
- **Password distribution:**
  - 500 common passwords (50%)
  - 300 weak password variations (30%)
  - 200 strong random passwords (20%)

Common passwords are sourced from SecLists. Weak variations are generated using common password patterns. Strong passwords are independently generated.

The dataset is synthetic and is intended for controlled academic experimentation. Do not use real user passwords or real account data.

## Migration Mechanism

1. A user submits their username and password.
2. For a legacy account, the application verifies the submitted password against its stored unsalted MD5 hash.
3. If authentication succeeds, the submitted plaintext password is immediately hashed using Argon2id.
4. The Argon2id hash replaces the legacy MD5 hash in the SQLite database.
5. On subsequent logins, the application verifies the password directly with Argon2id.
6. The migration state and migration activity are tracked by the application.

The intended end state is that migrated accounts no longer retain their original MD5 password hash.

**Argon2id configuration:**
- Memory cost: 19 MiB (19456 KiB)
- Time cost: 2
- Parallelism: 1

Each migrated account receives a unique salt through the Argon2id password-hashing implementation.

## Security Demonstrations

The project includes demonstrations of the following authentication and security mechanisms:

- Successful and unsuccessful login attempts.
- Rehash-on-next-login migration from MD5 to Argon2id.
- Verification of subsequent Argon2id logins.
- Progressive delays and temporary restrictions after repeated failures.
- Account-based and source-IP-based throttling.
- CSRF rejection.
- Argon2 verification-capacity protection.
- Inactive-account handling and migration-deadline policy.
- Automated security demonstration checks for progressive delays, account throttling, IP throttling, CSRF rejection, and Argon2 capacity protection.

### 1. Offline Dictionary Attack Demonstration (Hashcat)

The project includes a separate offline dictionary attack experiment using Hashcat to compare the cracking resistance of MD5 and Argon2id.

The experiment:

1. Generates a fresh sample of 200 synthetic accounts.
2. Uses the same selected accounts and plaintext passwords to generate corresponding MD5 and Argon2id hashes.
3. Includes 100 common passwords, 60 weak variations, and 40 strong passwords.
4. Uses the same candidate wordlist for both attacks.
5. Runs the MD5 dictionary attack and records recovered passwords, elapsed time, and cracking speed.
6. Runs the Argon2id dictionary attack with a 120-second runtime limit.
7. Compares recovery counts, percentages, progress, and execution times.
8. Displays examples of recovered passwords.

The experiment uses `data/seclists.txt` as its candidate wordlist. The synthetic password ground-truth file is used to prepare the experiment and is not supplied to Hashcat as an attack wordlist.

The Hashcat experiment is available in two ways:

- **Standalone terminal demonstration:** `hashcat_demo/password_hash_demo.py` provides an interactive menu for generating samples, running attacks, viewing comparisons, and displaying recovered examples.
- **Administrator dashboard integration:** The Flask admin dashboard provides an interactive interface for generating a fresh sample, running MD5 and Argon2id attacks, viewing live progress, displaying final-result summaries, comparing results, and viewing recovered password examples.

The offline experiment is separate from the application's main `data/users.db` database and does not modify the application's user accounts.

**Hashcat setup requirement:**

Keep the extracted Hashcat distribution folder named `hashcat-8.0.0` in the project root, alongside `app.py`. The executable must be located at:

`hashcat-8.0.0/hashcat.exe`

The project also requires the `hashcat_demo` folder and the configured candidate wordlist under `data/`.

Do not move or rename these folders without updating the corresponding paths in the demonstration script.

**Interpretation:** MD5 and Argon2id are tested against the same candidate list, but the Argon2id experiment has a fixed runtime limit. If the Argon2id attack stops because of this limit, the remaining hashes must not be described as uncrackable. The results demonstrate the difference in computational cost and the number of guesses that can be attempted within the configured time.

### 2. Incorrect Password-Storage Design Demonstration

The project includes `password_design_demo.py`, which demonstrates common password-storage design mistakes using the actual synthetic project dataset and a read-only inspection of the application's database.

The demonstration covers three areas:

**A. Salted SHA-256 vs. Argon2id**

- Measures the time required to hash the project dataset using salted SHA-256 and Argon2id.
- Compares hashing speed and computational cost.
- Uses the project's Argon2id configuration of 19 MiB memory cost, time cost 2, and parallelism 1.

The results demonstrate why adding a salt alone does not make a fast general-purpose hash such as SHA-256 suitable for password storage. Password-storage algorithms should make each guessing attempt computationally expensive.

**B. Global Salt vs. Unique Per-User Salts**

- Compares the use of one shared global salt with unique salts for individual accounts.
- Examines repeated-password groups in the synthetic dataset.
- Demonstrates how a global salt can reveal accounts using the same password through matching hashes.
- Demonstrates how unique salts prevent identical passwords from producing identical stored hashes.

**C. Retaining Legacy MD5 Hashes After Migration**

- Inspects the actual SQLite database without modifying it.
- Identifies the current distribution of MD5 and Argon2id accounts.
- Demonstrates the expected behavior when a successful legacy login is migrated.
- Shows why an incorrect password must not replace the existing stored hash.
- Demonstrates that retaining the original MD5 hash after migration leaves a weak password verifier exposed.

The script is available as:

`password_design_demo.py`

It provides an interactive terminal menu to run the individual comparisons or all demonstrations together.

**Database safety:** This demonstration reads the actual application database but does not modify user records or perform a migration. Its migration comparison is performed in memory.

### 3. Lockout and Denial-of-Service Demonstration

The project includes `password_lockout_demo.py`, which demonstrates how account-lockout policies can themselves become a denial-of-service (DoS) risk.

The demonstration uses the synthetic account dataset and compares three scenarios.

**A. Strict Account Lockout**

- Simulates five consecutive incorrect password attempts against an account.
- Locks the account after the threshold is reached.
- Attempts authentication using the account's correct password.
- Demonstrates that the legitimate user is denied access even with the correct password.

This illustrates how an attacker can intentionally lock another user's account without knowing their password.

**B. Temporary Account Lockout**

- Simulates five consecutive incorrect password attempts.
- Applies a temporary 60-second restriction.
- Demonstrates that a correct login is blocked while the restriction is active.
- Demonstrates that the legitimate user can log in after the restriction expires.

This illustrates how temporary restrictions can reduce the duration of an account-access disruption.

**C. Application Account/IP Rate-Limiting Comparison**

The demonstration uses the application's configured thresholds:

- Account-based threshold: 8 failed attempts within 600 seconds.
- IP-based threshold: 20 failed attempts within 300 seconds.
- Progressive delays: 0, 0, 2, 4, 8, 16, and 30 seconds.

It compares two attack scenarios:

- **IP-based attack:** An attacker targets multiple accounts from one IP address. The IP threshold is reached, while a legitimate login from a different IP remains allowed.
- **Account-based attack:** An attacker repeatedly targets one account. The account threshold is reached, and a legitimate login to that account is blocked even from a different IP address.

The script is available as:

`password_lockout_demo.py`

It provides an interactive menu for running the individual scenarios or the complete demonstration.

**Interpretation and scope:** These are controlled simulations using the synthetic dataset and the application's configured thresholds. They demonstrate the security consequences and trade-offs of different lockout policies; they do not perform a real external attack against the Flask application.

### 4. Argon2id Resource-Exhaustion Protection

Argon2id is intentionally computationally expensive. Its memory and processing requirements improve resistance to offline password guessing, but excessive concurrent password-verification operations can also consume application resources.

The application includes a concurrency-capacity protection mechanism for Argon2id verification.

The demonstration covers:

- A configured maximum of two concurrent Argon2 operations.
- A capacity check showing that two occupied slots are permitted.
- Rejection of an additional operation when the configured capacity is exhausted.
- Automated security demonstration checks for Argon2 capacity protection.

This demonstrates the trade-off between password-hashing security and application resource availability.

**Interpretation and scope:** The current capacity demonstration verifies the concurrency-control mechanism using an isolated capacity check. It should not be interpreted as a full-scale simultaneous HTTP load or stress test.

## Application and Event Monitoring

The Flask application provides user and administrator interfaces. The administrator interface includes migration information, authentication security events, and demonstration controls.

The administrator dashboard includes:

- Migration progress and account information.
- Authentication security events.
- Manual browser/DevTools activity and automated demonstration activity, separated where supported by the application.
- Offline Hashcat dictionary attack controls and results.
- Automated security demonstration tests.

### Terminal Activity Monitor

`watch_demo.py` provides a separate terminal monitor for newly recorded application events and account-state changes.

It monitors the following database tables when available:

- `live_security_events`
- `demo_events`
- `migration_events`
- `security_events`
- `auth_attempts`

It also monitors changes to account hash schemes and migration statuses.

The monitor displays approved event metadata and does not query or display password hashes, plaintext passwords, session secrets, or CSRF tokens.

**To start the monitor:**

1. Start the Flask application in the first PowerShell window.
2. Open a second PowerShell window in the project root.
3. Activate the virtual environment.
4. Run:

```powershell
.\.venv\Scripts\Activate.ps1
python watch_demo.py
```

The monitor polls for new activity every 0.20 seconds. Stop it using `Ctrl+C`.

**Important:** The monitor currently reads application events recorded in the SQLite database. Standalone terminal demonstrations do not automatically appear in this monitor unless they explicitly write compatible event records.

Event-history clearing is not currently documented as an available feature. Do not manually delete database tables or event records unless you have backed up the database and understand the effect.

## Repository Contents

The project directory contains the application, supporting scripts, data files, and offline attack demonstration resources.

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
│   └── generate_users.py
├── data/
│   ├── users.db
│   ├── ground_truth.csv
│   └── seclists.txt
└── backups/
```

The exact repository layout may evolve as the project changes.

### Important Data and Repository Notes

- `users.db` contains the local application database and synthetic account records.
- `ground_truth.csv` contains synthetic password ground truth and must not be included in a public repository.
- `seclists.txt` is the candidate wordlist used in the offline cracking demonstration.
- The extracted Hashcat distribution must be available locally for the offline attack demonstration.
- The `.venv` directory, Python caches, local database files, backups, generated attack samples, potfiles, and other sensitive or generated data should be excluded from public commits as appropriate.
- Review all data files before publishing the repository.

Do not commit real credentials, secret keys, virtual environments, caches, or sensitive data.

## Running the Project

For setup instructions, dependency installation, database generation, and application startup, refer to:

`RUNNING_THE_PROJECT.md`

The project requires Python and the dependencies listed in `requirements.txt`. Hashcat must also be available locally for the offline dictionary attack demonstration.

## Important Security and Academic Scope

This is an educational prototype, not a production authentication service. The Flask development server is intended for local demonstrations. Do not expose it directly to the public internet or use it to store real passwords.

MD5 is retained only to represent the legacy system and should not be used for new password storage.

The offline cracking, password-design, and lockout demonstrations use synthetic accounts and passwords in a controlled environment. Their purpose is to demonstrate the security differences between legacy and modern password-storage designs, as well as the trade-offs involved in authentication protections.

The project demonstrates that:

- Successful legacy authentication can be used to migrate stored passwords to Argon2id without requiring an immediate password reset.
- Unique per-user salts prevent identical passwords from producing identical stored hashes.
- Fast hashing algorithms such as MD5 and SHA-256 are unsuitable for password storage.
- Retaining legacy password hashes after migration preserves unnecessary security risk.
- Strict account lockout can be abused to deny legitimate users access.
- Temporary restrictions and IP-based rate limiting offer alternative approaches, although each has trade-offs.
- Argon2id's computational cost requires appropriate concurrency controls to protect application availability.

**Project documentation status:** This README describes the implemented migration mechanism, authentication protections, offline Hashcat dictionary attack, password-storage design comparisons, lockout/DoS demonstrations, Argon2id capacity protection, and activity-monitoring functionality.
