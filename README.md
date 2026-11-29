# Password Storage Migration Design

**Group 13 – Password Migration Project**

## Project Overview

This project demonstrates the migration of a legacy password-storage system that uses unsalted MD5 hashes to a more secure Argon2id password-hashing system.

The application uses a **rehash-on-next-login** approach. Existing users do not need to reset their passwords immediately: when a user successfully authenticates with the legacy password, the application hashes the submitted password with Argon2id and replaces the legacy MD5 hash.

The project also provides a controlled environment for demonstrating authentication protections, monitoring security events, and comparing the offline-cracking resistance of legacy MD5 hashes and Argon2id hashes.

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

The application currently supports the following demonstrations:

- Successful and unsuccessful login attempts.
- Rehash-on-next-login migration from MD5 to Argon2id.
- Verification of subsequent Argon2id logins.
- Progressive delays and temporary restrictions after repeated failures.
- Account-based and source-IP-based throttling.
- CSRF rejection.
- Argon2 verification-capacity protection.
- Inactive-account handling and migration-deadline policy.
- Automated security demonstration checks for progressive delays, account throttling, IP throttling, CSRF rejection, and Argon2 capacity protection.

### Offline Dictionary Attack Demonstration (Hashcat)

The project includes a separate offline dictionary attack experiment using Hashcat to compare the cracking resistance of MD5 and Argon2id.

The experiment:

1. Generates a fresh sample of 200 synthetic accounts.
2. Uses the same selected accounts and plaintext passwords to generate corresponding MD5 and Argon2id hashes.
3. Includes 100 common passwords, 60 weak variations, and 40 strong passwords.
4. Uses the same candidate wordlist for both attacks.
5. Runs the MD5 dictionary attack and records recovered passwords, elapsed time, and cracking speed.
6. Runs the Argon2id dictionary attack with a 120-second runtime limit.
7. Compares the recovery counts, percentages, progress, and execution times.
8. Displays examples of recovered passwords.

The experiment uses `data/seclists.txt` as its candidate wordlist. The synthetic password ground-truth file is used to prepare the experiment and is not supplied to Hashcat as an attack wordlist.

The Hashcat experiment is available in two ways:

- **Standalone terminal demonstration:** `hashcat_demo/password_hash_demo.py` provides an interactive menu for generating samples, running attacks, viewing comparisons, and displaying recovered examples.
- **Administrator dashboard integration:** The Flask admin dashboard provides an interactive interface for generating a fresh sample, running MD5 and Argon2id attacks, viewing live progress, displaying large final-result summaries, comparing results, and viewing recovered password examples.

The offline experiment is separate from the application's main `data/users.db` database and does not modify the application's user accounts.

**Hashcat setup requirement:**

Keep the extracted Hashcat distribution folder named `hashcat-8.0.0` in the project root, alongside `app.py`. The executable must be located at:

`hashcat-8.0.0/hashcat.exe`

The project also requires the `hashcat_demo` folder and the configured candidate wordlist under `data/`.

Do not move or rename these folders without updating the corresponding paths in the demonstration script.

**Interpretation:** MD5 and Argon2id are tested against the same candidate list, but the Argon2id experiment has a fixed runtime limit. If the Argon2id attack stops because of this limit, the remaining hashes must not be described as uncrackable. The results demonstrate the difference in computational cost and the number of guesses that can be attempted within the configured time.

### Remaining Planned Demonstrations

The following demonstrations are still planned and will be added to this documentation after their implementation and testing:

1. **Incorrect password-storage designs:**
   - Demonstrate why salted SHA-256 is still unsuitable for password storage.
   - Demonstrate the limitations of using a single global salt instead of unique per-user salts.
   - Demonstrate the security risk of retaining original MD5 hashes after successful migration.

2. **Lockout and Denial-of-Service comparison:**
   - Demonstrate how strict account lockout policies can be abused to deny legitimate users access.
   - Compare strict lockouts with temporary restrictions and account/IP-based rate limiting.

3. **Argon2id resource-exhaustion demonstration:**
   - Demonstrate how excessive concurrent authentication requests can consume resources through Argon2id verification.
   - Demonstrate how limiting concurrent Argon2id operations helps mitigate resource exhaustion.

## Application and Event Monitoring

The Flask application provides user and administrator interfaces. The administrator interface includes migration information and authentication security events.

Security events are separated into manual browser/DevTools activity and automated demonstration activity where supported by the current application version.

The administrator dashboard also includes the offline Hashcat dictionary attack demonstration and the existing security demonstration tests.

`watch_demo.py` is a separate terminal monitor for newly recorded security events. Start it in a second terminal after starting Flask.

Event-history clearing is not currently documented as an available feature. Do not manually delete database tables or event records unless you have backed up the database and understand the effect.

## Repository Contents

The project directory contains the application, supporting scripts, data files, and offline attack demonstration resources. A typical local project contains:

```text
Password-Migration-Project/
├── app.py
├── app_old_latest.py
├── watch_demo.py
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

The exact repository layout may evolve as the remaining demonstrations are implemented.

Do not commit real credentials, secret keys, virtual environments, caches, or sensitive data. Review the data files before publishing the repository. In particular, `ground_truth.csv` contains synthetic password ground truth and should not be included in a public repository used for the cracking demonstration.

The extracted Hashcat distribution must be available locally for the offline attack demonstration. Ensure that the required executable and supporting files are present when setting up the project.

## Important Security and Academic Scope

This is an educational prototype, not a production authentication service. The Flask development server is intended for local demonstrations. Do not expose it directly to the public internet or use it to store real passwords.

MD5 is retained only to represent the legacy system and should not be used for new password storage.

The offline cracking experiment uses synthetic accounts and passwords in a controlled environment. Its purpose is to demonstrate the difference between fast legacy hashing and memory-hard password hashing.

**Project documentation status:** This README describes the implemented migration mechanism, authentication protections, monitoring features, and Hashcat offline dictionary attack demonstration. The remaining planned demonstrations will be documented and incorporated into the project after implementation and testing.
