# Password Strength Analyzer & Secure Generator

## Project Overview

This project is a command-line cybersecurity toolkit written in Python for the CS50P Final Project. It solves a real-world problem: most people have no reliable way to understand whether their password is truly secure, or whether it has already been leaked in a known data breach. This tool provides instant, scientifically grounded feedback in the terminal.

The application combines three security disciplines: **information theory** (Shannon Entropy), **cryptographic randomness** (the `secrets` module), and **live threat intelligence** (the HaveIBeenPwned breach API).

---

## Files

### `project.py` — Main Application

Contains four functions plus an interactive CLI menu:

**`check_strength(password)`**
Evaluates a password using Shannon Entropy and a multi-factor scoring rubric. Shannon Entropy is calculated with the formula **E = L × log₂(R)**, where L is the password length and R is the character-pool size (26 for lowercase-only, up to 94 for all four character classes combined). In addition to entropy, the function awards points for length and character diversity, and penalizes common passwords, repeated characters, and sequential patterns. It returns a score from 0 to 100, a human-readable label, the raw entropy value in bits, the pool size used, a list of detected issues, and a list of improvement tips.

**`generate_password(length, use_symbols)`**
Generates a cryptographically secure random password using Python's `secrets` module. The `secrets` module is backed by the operating system's entropy source (`/dev/urandom` on Linux/macOS, `CryptGenRandom` on Windows), making it genuinely unpredictable — unlike the standard `random` module, whose Mersenne Twister state can be reconstructed by an attacker after observing enough outputs. The function guarantees that at least one character from each required class is present, then shuffles using `secrets.SystemRandom` to avoid predictable positions.

**`check_breach(password)`**
Uses the **HaveIBeenPwned (HIBP) k-anonymity API** to check whether the password has appeared in known data breaches. The k-anonymity technique ensures privacy: only the first five characters of the SHA-1 hash are sent to the server; the rest of the comparison happens locally. This means the full password (and full hash) never leaves the user's machine. If the `requests` library is unavailable or the API is unreachable, the function falls back to a local list of 50 commonly breached passwords.

**`estimate_crack_time(password)`**
Estimates how long a brute-force attack would take at 10 billion guesses per second (a realistic figure for a modern GPU cluster). The calculation is: combinations = R^L, then seconds = combinations ÷ 10¹⁰. Results are formatted as a human-readable duration from "less than 1 second" to scientific notation in years.

### `test_project.py` — Test Suite

Contains 36 unit tests across four test classes. Tests cover correct outputs for expected inputs, edge cases (empty strings, non-string types), error-raising behavior (`ValueError`, `TypeError`), statistical properties of the password generator (randomness, character-class guarantees), and the correctness of the Shannon Entropy formula.

### `requirements.txt`

- `pytest` — test runner
- `requests` — HTTP client for the HIBP breach API

All other modules (`hashlib`, `math`, `re`, `secrets`, `string`, `sys`) are standard library and need no installation.

---

## Design Decisions

**Why Shannon Entropy instead of simple if-else checks?**
Entropy gives a mathematically rigorous measure of unpredictability. A password with 70 bits of entropy is objectively harder to brute-force than one with 40 bits, regardless of which specific characters it contains.

**Why `secrets` instead of `random`?**
The `random` module is a pseudo-random number generator; its internal state is predictable if an attacker observes enough outputs. `secrets` delegates to the OS-level CSPRNG, which is the same source used by TLS and SSH key generation.

**Why the HIBP k-anonymity API?**
Sending a full password (or even its full hash) to an external server is a privacy risk. K-anonymity solves this elegantly: only a 5-character prefix is sent, and the server cannot determine which specific hash (and thus which password) you were checking.

**Why fall back to a local list?**
The tool must remain useful even without internet access or when `requests` is not installed. The local list covers the 50 most commonly breached passwords and ensures the core security check always works.

---

## How to Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Launch the interactive CLI
python project.py

# 3. Run the full test suite
python -m pytest test_project.py -v
```
