# Project Status and Remaining Work

**Project:** Password Storage Migration Design  
**Group:** 13  
**Purpose:** Track implementation progress, completed demonstrations, testing evidence, and remaining work before final submission.

> This status document reflects the implementation and testing information currently recorded by the project team. Items marked "implemented / exercised" have been described as working in the current local application or standalone demonstrations. Items not verified are marked accordingly rather than assumed complete.

## 1. Project Objective

Migrate a legacy authentication database that stores unsalted MD5 password hashes to Argon2id using rehash-on-next-login.

The project demonstrates the security improvement through controlled authentication tests, database inspection, password-storage design comparisons, offline dictionary-cracking experiments, and authentication-protection demonstrations.

## 2. Dataset and Environment

| Item | Current design |
|---|---|
| Group | 13 |
| Personalization seed | 13 mod 4 = 1 |
| Synthetic accounts | 1,000 |
| Common passwords | 500 (50%) |
| Weak variations | 300 (30%) |
| Strong random passwords | 200 (20%) |
| Database | SQLite |
| Web application | Flask |
| Password hashing | Legacy unsalted MD5; target Argon2id |
| Argon2id parameters | m=19 MiB (19,456 KiB), t=2, p=1 |
| Local development address | 127.0.0.1:5000 |
| Offline cracking tool | Hashcat 8.0.0 |

The dataset is synthetic. The ground-truth file is for evaluation and experiment preparation only and must not be supplied to the cracking tool as an attack wordlist.

## 3. Implemented Application Functionality

### Authentication and Migration

- [x] Flask login application backed by SQLite.
- [x] Legacy MD5 password verification.
- [x] Successful legacy login triggers Argon2id rehashing.
- [x] Legacy hash is replaced by the Argon2id hash on successful migration.
- [x] Subsequent login verifies using Argon2id.
- [x] User dashboard and administrator dashboard.
- [x] Migration progress and account/migration information available in the administrator interface.
- [x] Inactive-account deadline and forced-reset prompt behavior exercised in a local test.

### Authentication Protections and Event Logging

- [x] Failed-login event logging.
- [x] Successful-login event logging.
- [x] Account-based failure throttling.
- [x] Source-IP-based failure throttling.
- [x] Progressive delay behavior.
- [x] CSRF validation and rejection.
- [x] Argon2 verification concurrency-capacity protection.
- [x] Security event records distinguish manual request activity and automated demonstration activity in the current dashboard implementation.
- [x] Separate terminal monitor (`watch_demo.py`) for newly recorded security events and account-state changes.
- [x] Eastern Time display support; Windows setup requires the `tzdata` package if system time-zone data is unavailable.

Current protection values recorded in the implementation notes:

| Protection | Configured value |
|---|---:|
| Account failure threshold | 8 failures |
| Account failure window | 600 seconds |
| Source-IP failure threshold | 20 failures |
| Source-IP failure window | 300 seconds |
| Progressive cooldown sequence | 0, 0, 2, 4, 8, 16, 30 seconds |
| Concurrent Argon2 operations | 2 |

These are the currently recorded values. Verify the active `app.py` before presenting them as final configuration.

## 4. Tests Already Exercised

The following behaviors have been manually exercised in the local application according to the project notes:

- [x] Correct legacy credentials authenticate and trigger migration.
- [x] A subsequent login uses the migrated Argon2id hash.
- [x] Incorrect credentials are rejected without changing the stored password hash.
- [x] Progressive delays occur after repeated failed attempts.
- [x] Account failure threshold is enforced.
- [x] IP failure threshold is enforced across different account names from the same local source IP.
- [x] Missing/invalid CSRF token is rejected with HTTP 400.
- [x] Argon2 concurrency semaphore allows two occupied slots and rejects a third acquisition in the isolated capacity check.
- [x] Automated security demonstration suite previously reported all five checks passing: progressive delay, account throttling, IP throttling, CSRF rejection, and Argon2 capacity protection.
- [x] Live terminal monitor was exercised and displayed newly recorded events.

**Testing qualification:** The isolated semaphore check does not by itself prove that simultaneous real HTTP requests were tested under load. Automated rate-limit demonstration routines may use synthetic test history; label those as automated tests rather than real browser attempts.

## 5. Completed Research Demonstrations

### 5.1 Offline Dictionary Attack Demonstration (Hashcat)

**Script:** `hashcat_demo/password_hash_demo.py`

<badge>Implemented / exercised</badge>

The offline dictionary attack experiment compares MD5 and Argon2id using corresponding hashes generated from the same 200 synthetic accounts.

The experiment includes:

- 100 common passwords.
- 60 weak variations.
- 40 strong passwords.
- The same candidate wordlist for both attacks.
- A 120-second runtime limit for the Argon2id attack.
- Recovery counts, percentages, elapsed time, cracking speed, and progress.
- Examples of recovered passwords.

The experiment is available through:

- Standalone terminal menu.
- Integrated administrator dashboard with sample generation, attack execution, progress monitoring, final-result summaries, comparisons, and recovered examples.

**Previously recorded example results:**

| Measurement | MD5 | Argon2id |
|---|---:|---:|
| Sample hashes | 200 | 200 |
| Candidate words | 10,001 | 10,001 |
| Recovered passwords | 100 | 11 |
| Recovery percentage | 50% | 5.5% |
| Elapsed time | ~4 seconds | ~127 seconds |
| Recorded speed | ~11,845.3 kH/s | ~1,887 H/s |
| Status | Exhausted | Aborted (Runtime) |

These are example results from a previous execution, not guaranteed results for every fresh sample.

**Interpretation:** MD5 completed the candidate list quickly, while the Argon2id experiment processed only a fraction of its workload within the configured runtime. The remaining Argon2id hashes must not be described as uncrackable. The comparison demonstrates the increased computational cost of password guessing with Argon2id.

The experiment is separate from the application's main `data/users.db` database and does not modify application accounts.

### 5.2 Incorrect Password-Storage Design Demonstration

**Script:** `password_design_demo.py`

<badge>Implemented / exercised</badge>

This demonstration uses the synthetic project dataset and performs read-only inspection of the application's SQLite database.

It covers three comparisons:

**A. Salted SHA-256 vs. Argon2id**

- Measures hashing time for the project dataset.
- Compares hashing speed and computational cost.
- Uses the project's Argon2id configuration.

Previously recorded example results:

| Measurement | Salted SHA-256 | Argon2id |
|---|---:|---:|
| Accounts | 1,000 | 1,000 |
| Execution time | ~0.0013 seconds | ~19.9667 seconds |
| Recorded speed | ~799,488 hashes/s | ~50.1 hashes/s |

The recorded result demonstrates that salted SHA-256 remains too fast for password storage compared with a deliberately expensive password-hashing algorithm.

**B. Global Salt vs. Unique Per-User Salts**

- Compares the use of one shared salt with unique salts for individual accounts.
- Examines repeated-password groups in the dataset.
- Demonstrates how a global salt can expose identical passwords through matching hashes.
- Demonstrates how unique salts prevent identical passwords from producing identical stored hashes.

Previously recorded results:

- 12 duplicate-password groups.
- 25 accounts participating in repeated-password groups.
- Global-salt repeated hash groups: 12.
- Unique-salt repeated hash groups: 0.

**C. Retaining Legacy MD5 Hashes After Migration**

- Inspects the actual SQLite database without modifying it.
- Identifies the current hash-scheme and migration-status distribution.
- Demonstrates the expected behavior of a successful migration in memory.
- Shows that an incorrect password does not replace the existing stored hash.
- Demonstrates that a retained MD5 hash remains a weak verifier even after a separate Argon2id hash has been generated.

Previously recorded database snapshot:

| Hash scheme / migration state | Accounts |
|---|---:|
| MD5 / pending | 995 |
| Argon2id / migrated | 5 |
| Total | 1,000 |

These counts describe the database at the time of the previous inspection and may change as accounts migrate.

**Database safety:** The demonstration reads the actual application database but does not modify user records or perform a migration. Its migration comparison is performed in memory.

### 5.3 Lockout and Denial-of-Service Demonstration

**Script:** `password_lockout_demo.py`

<badge>Implemented / exercised</badge>

This demonstration uses the synthetic account dataset to compare strict account lockout, temporary restrictions, and application account/IP rate-limiting behavior.

**A. Strict Account Lockout**

- Simulates five consecutive incorrect password attempts.
- Locks the account after the threshold is reached.
- Attempts authentication using the correct password.
- Demonstrates that the legitimate user is denied access.

**Result:** An attacker can intentionally cause an account-access denial without knowing the legitimate user's password.

**B. Temporary Account Lockout**

- Simulates five consecutive incorrect password attempts.
- Applies a temporary 60-second restriction.
- Demonstrates that a correct login is blocked at +10 seconds.
- Demonstrates that the correct login succeeds at +61 seconds.

**Result:** Temporary restrictions reduce the duration of the disruption and allow the legitimate user to regain access automatically.

**C. Application Account/IP Rate-Limiting Comparison**

The demonstration uses the application's recorded protection settings:

| Protection | Value |
|---|---:|
| Account failure threshold | 8 |
| Account failure window | 600 seconds |
| IP failure threshold | 20 |
| IP failure window | 300 seconds |
| Progressive cooldown sequence | 0, 0, 2, 4, 8, 16, 30 seconds |

Two scenarios were exercised:

- **IP-based attack:** 20 failed attempts against 20 different accounts from one attacker IP. The IP threshold was reached, while a legitimate login from a different IP was allowed.
- **Account-based attack:** 8 failed attempts against one account. The account threshold was reached, and the legitimate user was blocked even when attempting from a different IP.

**Interpretation:** Strict account lockout can become a DoS vulnerability. Temporary restrictions and IP-based throttling offer alternative protections, although account-based restrictions can still affect legitimate users.

**Testing qualification:** These are controlled simulations using the synthetic dataset and configured thresholds. They do not represent a real external attack or actual HTTP requests sent against the Flask application.

### 5.4 Argon2id Resource-Exhaustion Protection

<badge>Implemented / exercised</badge>

Argon2id intentionally consumes memory and processing resources to make password guessing more expensive. However, excessive concurrent verification operations can also affect application availability.

The application includes a concurrency-capacity protection mechanism.

The demonstration covers:

- A configured maximum of two concurrent Argon2 operations.
- Two occupied slots being permitted.
- Rejection of an additional operation when capacity is exhausted.
- Automated security demonstration checks for Argon2 capacity protection.

**Testing qualification:** The isolated capacity check was exercised successfully. A full-scale simultaneous HTTP load or stress test has not been verified.

## 6. Current Dashboard and Monitoring State

- [x] Administrator dashboard includes separate Manual tests and Automated tests tabs.
- [x] Event list includes source/category labels to distinguish manual browser/DevTools activity from automated demonstration activity.
- [x] Offline Hashcat demonstration integrated into the administrator dashboard.
- [x] Hashcat sample generation, attack execution, progress, final summaries, comparisons, and recovered examples exercised.
- [x] Separate terminal activity monitor (`watch_demo.py`) implemented and exercised.
- [x] Timestamp sorting issue in the terminal monitor addressed by normalizing numeric Unix timestamps and ISO timestamp strings before sorting.
- [x] Account hash-scheme and migration-status changes monitored by the terminal monitor.

**Still requiring verification:**

- [ ] Re-test both dashboard tabs after a clean Flask restart.
- [ ] Confirm manual browser/DevTools events appear only in the Manual tab.
- [ ] Confirm automated test events appear only in the Automated tab.
- [ ] Confirm displayed counters update consistently with newly recorded events.
- [ ] Confirm the monitor remains stable during repeated IP-throttling events.
- [ ] Decide whether standalone password-design and lockout demonstrations should also write metadata-only events to a shared monitor stream. They currently run as separate terminal demonstrations and are not automatically included in the database event monitor.

**Event-history clearing:** The Clear event-history button has not been implemented. A previous attempt caused errors/side effects, so it remains deferred. Do not manually delete database tables or event records without a backup and a clear understanding of their effects.

The event-history counters should be checked to ensure they represent the intended metric (event totals versus complete test-run totals). Do not describe them as test-run counts unless the implementation explicitly counts runs.

## 7. Remaining Implementation and Validation Work

### High Priority

- [ ] Review the current `app.py` after recent dashboard edits and confirm there are no unintended changes.
- [ ] Re-test both dashboard tabs after a clean Flask restart.
- [ ] Verify event separation and dashboard counters.
- [ ] Confirm the `watch_demo.py` timestamp fix with real application activity.
- [ ] Decide whether standalone demonstrations need integration with the terminal monitor.
- [ ] Implement event-history clearing only if still required, with a database backup and strict separation from user accounts, password hashes, migration state, and rate-limit state.
- [ ] Verify the application from a clean GitHub clone using `requirements.txt`.
- [ ] Run the available pytest suite and record the results.

### Research Demonstrations and Analysis

- [x] Implement and exercise the salted SHA-256 vs. Argon2id comparison.
- [x] Implement and exercise the global-salt vs. unique-salt comparison.
- [x] Implement and exercise the MD5-retention demonstration.
- [x] Implement and exercise the strict-lockout vs. temporary-lockout comparison.
- [x] Exercise the account/IP rate-limiting scenarios.
- [x] Exercise the Argon2id concurrency-capacity check.
- [x] Implement the offline MD5-versus-Argon2id Hashcat experiment and administrator dashboard integration.
- [ ] Preserve final Hashcat experiment outputs and exact commands/configuration needed to reproduce the final comparison.
- [ ] Demonstrate and document database compromise scenarios before, during, and after migration.
- [ ] Finalize the inactive-account strategy, including the migration deadline and forced-reset behavior for accounts that remain unmigrated.
- [ ] Verify the complete inactive-account workflow, including database hash replacement after a forced password reset. The reset prompt was exercised, but full hash replacement after reset has not been confirmed in the available notes.

### Final Project Preparation

- [ ] Capture clear screenshots of migration before/after states.
- [ ] Capture manual authentication and security-protection evidence.
- [ ] Capture automated test results with clear labels.
- [ ] Capture password-design comparison results.
- [ ] Capture lockout/DoS demonstration results.
- [ ] Capture Hashcat MD5 and Argon2id comparisons.
- [ ] Prepare a concise explanation of why Argon2id is more resistant to offline guessing than unsalted MD5.
- [ ] Document limitations: synthetic dataset, local development server, test-only credentials, and any unimplemented policies.
- [ ] Rehearse the live demonstration and ensure demo accounts are not already rate-limited.
- [ ] Review the repository for secrets, real credentials, and ground-truth leakage before publishing to GitHub.

## 8. Important Design Decisions and Limitations

- MD5 exists only to represent the legacy system; it is not suitable for new password storage.
- Rehash-on-next-login avoids an immediate password-reset requirement for active users.
- Unique per-user salts prevent identical passwords from producing identical stored hashes.
- Fast general-purpose hashing algorithms such as SHA-256 are not appropriate for password storage, even when salted.
- Retaining legacy MD5 hashes after migration preserves unnecessary security risk.
- Strict account lockout can be abused to deny legitimate users access.
- Temporary restrictions and progressive delays are preferable to permanent lockout for reducing denial-of-service risk.
- IP-based throttling helps address attacks targeting multiple accounts from one source, but it has limitations when attackers distribute requests across different IP addresses.
- Argon2 verification consumes resources; concurrent verification should remain bounded.
- The offline Hashcat experiment has a fixed Argon2id runtime limit. Incomplete cracking progress must not be interpreted as proof that hashes are impossible to crack.
- The project is an educational prototype, not a production-ready authentication service.

## 9. Next Recommended Work Order

1. Freeze the currently working login and migration behavior.
2. Back up the current project and SQLite database.
3. Verify manual/automated event separation and dashboard counters.
4. Verify the updated terminal monitor during authentication and IP-throttling activity.
5. Complete database compromise scenarios before, during, and after migration.
6. Finish inactive-account policy validation, including forced-reset hash replacement.
7. Preserve final Hashcat experiment outputs and reproducibility details.
8. Run the pytest suite and verify the project from a clean environment.
9. Capture final screenshots and prepare the live demonstration.
10. Review the repository for secrets and ground-truth leakage before publishing.

## 10. Overall Project Status

The core password migration application and the major security demonstrations are implemented and have been exercised locally.

Completed work now includes:

- Legacy MD5-to-Argon2id rehash-on-next-login.
- Authentication protections and event logging.
- Offline Hashcat dictionary attack comparison.
- Incorrect password-storage design comparisons.
- Lockout and DoS policy comparisons.
- Argon2id concurrency-capacity protection.
- Administrator dashboard demonstration integration.
- Terminal activity monitoring.

The remaining work is primarily final validation, database compromise scenario documentation, inactive-account workflow verification, reproducibility testing, and preparation of submission evidence.

**Current status:** Core implementation and major demonstrations completed; final validation and submission preparation remain.
