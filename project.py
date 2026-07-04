"""
CS50P Final Project — Password Strength Analyzer & Secure Generator
====================================================================
Author : CS50P Student
Date   : 2025

A command-line cybersecurity toolkit that:
  • Checks password strength via Shannon Entropy + multi-factor scoring
  • Generates cryptographically secure passwords  (secrets module)
  • Checks whether a password has been leaked in known data-breaches
    using the HaveIBeenPwned k-anonymity API (no full password ever sent)
  • Estimates brute-force crack time
"""

import hashlib
import math
import re
import secrets
import string
import sys
from typing import Optional

try:
    import requests
    _REQUESTS_AVAILABLE = True
except ImportError:
    _REQUESTS_AVAILABLE = False


# ── Common / notorious passwords (local fallback for check_breach) ─────────────
_COMMON_PASSWORDS: set[str] = {
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "iloveyou", "trustno1", "sunshine",
    "master", "welcome", "shadow", "ashley", "football",
    "jesus", "michael", "ninja", "mustang", "password1",
    "admin", "letmein", "monkey", "abc123", "superman",
    "batman", "passw0rd", "charlie", "donald", "password123",
    "qwerty123", "qwertyuiop", "iloveyou1", "zxcvbnm", "hello",
    "lovely", "1q2w3e", "princess", "rockyou", "pass",
    "hello123", "666666", "654321", "google", "test",
}

HIBP_API_URL = "https://api.pwnedpasswords.com/range/{prefix}"


# ══════════════════════════════════════════════════════════════════════════════
#  CORE FUNCTION 1 — check_strength
# ══════════════════════════════════════════════════════════════════════════════

def check_strength(password: str) -> dict:
    """
    Evaluate password strength using Shannon Entropy and multi-factor scoring.

    Shannon Entropy Formula:  E = L × log₂(R)
      L = password length
      R = character-pool size (26 lowercase, +26 upper, +10 digits, +32 special)

    Parameters
    ----------
    password : str  — The plaintext password to evaluate (must not be empty).

    Returns
    -------
    dict with:
        score        (int)   0-100
        label        (str)   "Very Weak" | "Weak" | "Moderate" | "Strong" | "Very Strong"
        entropy_bits (float) Shannon entropy E = L * log2(R)
        pool_size    (int)   Character-set pool size R used in entropy calc
        issues       (list)  Human-readable problems found
        tips         (list)  Actionable improvement suggestions
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string.")
    if not password:
        raise ValueError("password cannot be empty.")

    issues: list[str] = []
    tips:   list[str] = []
    score = 0
    length = len(password)

    # ── Character-set detection ────────────────────────────────────────────────
    has_lower   = bool(re.search(r"[a-z]", password))
    has_upper   = bool(re.search(r"[A-Z]", password))
    has_digit   = bool(re.search(r"\d",   password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))

    # ── Pool size R (for Shannon Entropy) ─────────────────────────────────────
    pool_size = 0
    if has_lower:   pool_size += 26
    if has_upper:   pool_size += 26
    if has_digit:   pool_size += 10
    if has_special: pool_size += 32
    pool_size = max(pool_size, 1)

    # ── Shannon Entropy: E = L * log2(R) ──────────────────────────────────────
    entropy_bits = round(length * math.log2(pool_size), 2)

    # ── 1. Length scoring (up to 40 pts) ─────────────────────────────────────
    if length < 8:
        issues.append(f"Too short — only {length} character(s).")
        tips.append("Use at least 12 characters.")
    elif length < 12:
        score += 20
        tips.append("Increase length to 16+ characters for better security.")
    elif length < 16:
        score += 30
    else:
        score += 40

    # ── 2. Character diversity (10 pts per satisfied category, max 40) ────────
    diversity = sum([has_lower, has_upper, has_digit, has_special])
    score += diversity * 10

    if not has_lower:
        issues.append("No lowercase letters.")
        tips.append("Add lowercase letters (a–z).")
    if not has_upper:
        issues.append("No uppercase letters.")
        tips.append("Add uppercase letters (A–Z).")
    if not has_digit:
        issues.append("No digits.")
        tips.append("Include numbers (0–9).")
    if not has_special:
        issues.append("No special characters.")
        tips.append("Add symbols like !@#$%^&*.")

    # ── 3. Common-password penalty ────────────────────────────────────────────
    if password.lower() in _COMMON_PASSWORDS:
        score = max(0, score - 40)
        issues.append("This is a commonly known / breached password.")
        tips.append("Never use well-known passwords — pick something unique.")

    # ── 4. Repeated characters ────────────────────────────────────────────────
    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 10)
        issues.append("Contains repeated characters (e.g. 'aaa').")
        tips.append("Avoid repeating the same character three or more times.")

    # ── 5. Sequential patterns ────────────────────────────────────────────────
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)", password, re.I):
        score = max(0, score - 10)
        issues.append("Contains sequential characters (e.g. '123' or 'abc').")
        tips.append("Avoid sequential patterns.")

    # ── Label ─────────────────────────────────────────────────────────────────
    score = min(100, max(0, score))
    if   score >= 80: label = "Very Strong"
    elif score >= 60: label = "Strong"
    elif score >= 40: label = "Moderate"
    elif score >= 20: label = "Weak"
    else:             label = "Very Weak"

    return {
        "score":        score,
        "label":        label,
        "entropy_bits": entropy_bits,
        "pool_size":    pool_size,
        "issues":       issues,
        "tips":         tips,
    }


# ══════════════════════════════════════════════════════════════════════════════
#  CORE FUNCTION 2 — generate_password
# ══════════════════════════════════════════════════════════════════════════════

def generate_password(length: int = 16, use_symbols: bool = True) -> str:
    """
    Generate a cryptographically secure random password using the `secrets` module.

    The `secrets` module delegates to the OS entropy source (e.g. /dev/urandom
    on Linux, CryptGenRandom on Windows) — unlike `random`, it is NOT
    predictable and is safe for security-sensitive applications.

    Parameters
    ----------
    length     : int  — Desired password length (minimum 4).
    use_symbols: bool — If True, include special characters; otherwise digits +
                        lowercase + uppercase only.

    Returns
    -------
    str — A randomly generated password that satisfies the chosen settings.

    Raises
    ------
    ValueError  — If length < 4 or use_symbols is not bool.
    TypeError   — If length is not an integer.
    """
    if not isinstance(length, int):
        raise ValueError("length must be an integer.")
    if length < 4:
        raise ValueError("length must be >= 4.")
    if not isinstance(use_symbols, bool):
        raise ValueError("use_symbols must be a boolean (True or False).")

    # Build the character pool
    pool = string.digits + string.ascii_lowercase + string.ascii_uppercase

    # Mandatory characters guarantee all required classes are present
    mandatory: list[str] = [
        secrets.choice(string.digits),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
    ]

    if use_symbols:
        special = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        pool += special
        mandatory.append(secrets.choice(special))

    # Fill remaining slots
    remaining = length - len(mandatory)
    rest = [secrets.choice(pool) for _ in range(remaining)]

    # Shuffle — mandatory chars must NOT always appear at fixed positions
    all_chars = mandatory + rest
    secrets.SystemRandom().shuffle(all_chars)

    return "".join(all_chars)


# ══════════════════════════════════════════════════════════════════════════════
#  CORE FUNCTION 3 — check_breach
# ══════════════════════════════════════════════════════════════════════════════

def check_breach(password: str) -> dict:
    """
    Check whether *password* has appeared in known data breaches.

    Privacy-safe k-anonymity method (HaveIBeenPwned API):
      1. SHA-1 hash the password.
      2. Send only the first 5 hex characters to the API.
      3. The API returns all hashes that share that 5-char prefix.
      4. We check locally whether the remainder of our hash is in the list.
      → The full password (and full hash) never leaves the machine.

    Falls back to a local common-password list if `requests` is unavailable
    or the API is unreachable.

    Parameters
    ----------
    password : str — The plaintext password to check.

    Returns
    -------
    dict with:
        pwned       (bool)  True if found in breach data
        count       (int)   Number of times seen in breaches (0 if not found)
        method      (str)   "hibp_api" or "local_list"
        message     (str)   Human-readable result
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string.")
    if not password:
        raise ValueError("password cannot be empty.")

    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix    = sha1_hash[:5]
    suffix    = sha1_hash[5:]

    # ── Try HaveIBeenPwned API ────────────────────────────────────────────────
    if _REQUESTS_AVAILABLE:
        try:
            resp = requests.get(
                HIBP_API_URL.format(prefix=prefix),
                timeout=5,
                headers={"Add-Padding": "true"},
            )
            resp.raise_for_status()

            # Each line: "HASH_SUFFIX:COUNT"
            for line in resp.text.splitlines():
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                h, count_str = parts
                if h.strip() == suffix:
                    count = int(count_str.strip())
                    return {
                        "pwned":   True,
                        "count":   count,
                        "method":  "hibp_api",
                        "message": (
                            f"🚨 Found {count:,} times in known data breaches! "
                            "Change this password immediately."
                        ),
                    }

            return {
                "pwned":   False,
                "count":   0,
                "method":  "hibp_api",
                "message": "✅ Not found in any known breach database (HIBP API).",
            }

        except Exception:
            pass  # fall through to local list

    # ── Local fallback ────────────────────────────────────────────────────────
    found = password.lower() in _COMMON_PASSWORDS
    return {
        "pwned":   found,
        "count":   1 if found else 0,
        "method":  "local_list",
        "message": (
            "🚨 This password is in the local common-password list. "
            "Change it immediately!"
            if found
            else "✅ Not found in the local common-password list."
        ),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  BONUS FUNCTION 4 — estimate_crack_time
# ══════════════════════════════════════════════════════════════════════════════

def estimate_crack_time(password: str) -> dict:
    """
    Estimate brute-force crack time at 10 billion guesses / second (GPU rig).

    Uses the same pool-size logic as Shannon Entropy: combinations = R^L

    Parameters
    ----------
    password : str

    Returns
    -------
    dict with:  combinations, seconds, human_readable, warning
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string.")
    if not password:
        raise ValueError("password cannot be empty.")

    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"\d",    password): pool += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool += 32
    pool = max(pool, 1)

    combinations       = pool ** len(password)
    GUESSES_PER_SECOND = 10_000_000_000
    seconds            = combinations / GUESSES_PER_SECOND

    if   seconds < 1:              hr = "less than 1 second";  warn = "⚠️  Cracked instantly!"
    elif seconds < 60:             hr = f"{seconds:.1f} seconds";        warn = "⚠️  Cracked in seconds."
    elif seconds < 3_600:          hr = f"{seconds/60:.1f} minutes";     warn = "⚠️  Cracked in minutes."
    elif seconds < 86_400:         hr = f"{seconds/3_600:.1f} hours";    warn = "⚠️  Cracked within a day."
    elif seconds < 31_536_000:     hr = f"{seconds/86_400:.1f} days";    warn = "Might hold for a while."
    elif seconds < 3_153_600_000:  hr = f"{seconds/31_536_000:.1f} years"; warn = "✅  Reasonably secure."
    else:                          hr = f"{seconds/31_536_000:.2e} years"; warn = "✅  Practically uncrackable."

    return {"combinations": combinations, "seconds": seconds,
            "human_readable": hr, "warning": warn}


# ══════════════════════════════════════════════════════════════════════════════
#  CLI helpers
# ══════════════════════════════════════════════════════════════════════════════

def _bar(score: int, width: int = 30) -> str:
    filled = int(score / 100 * width)
    return f"[{'█' * filled}{'░' * (width - filled)}] {score}/100"


def _display(password: str) -> None:
    s = check_strength(password)
    c = estimate_crack_time(password)
    b = check_breach(password)

    print("\n" + "═" * 58)
    print("  🔍  PASSWORD SECURITY REPORT")
    print("═" * 58)
    print(f"  Password   : {'*' * len(password)}  (length: {len(password)})")
    print(f"  Strength   : {s['label']}")
    print(f"  Score      : {_bar(s['score'])}")
    print(f"  Entropy    : {s['entropy_bits']} bits  "
          f"(pool R={s['pool_size']}, E = {len(password)} × log₂({s['pool_size']}))")
    print(f"  Crack time : {c['human_readable']}")
    print(f"  Assessment : {c['warning']}")
    print(f"  Breach     : {b['message']}")

    if s["issues"]:
        print("\n  ❌  Issues:")
        for i in s["issues"]: print(f"      • {i}")
    if s["tips"]:
        print("\n  💡  Tips:")
        for t in s["tips"]:   print(f"      • {t}")
    print("═" * 58 + "\n")


def main() -> None:
    print("\n╔══════════════════════════════════════════════════╗")
    print("║   🔐  PASSWORD ANALYZER & SECURE GENERATOR       ║")
    print("║            CS50P Final Project                   ║")
    print("╚══════════════════════════════════════════════════╝\n")

    while True:
        print("  [1]  Analyze a password")
        print("  [2]  Generate a secure password")
        print("  [3]  Check breach status (HIBP API)")
        print("  [4]  Estimate crack time")
        print("  [0]  Exit\n")

        choice = input("Choice: ").strip()

        if choice == "0":
            print("Goodbye! Stay secure. 🔒")
            sys.exit(0)

        elif choice == "1":
            pw = input("Enter password to analyze: ")
            try:    _display(pw)
            except ValueError as e: print(f"Error: {e}\n")

        elif choice == "2":
            try:
                raw = input("Length (default 16): ").strip()
                length = int(raw) if raw else 16
                sym = input("Include symbols? (Y/n): ").strip().lower()
                use_symbols = sym != "n"
                pw = generate_password(length, use_symbols)
                print(f"\n  ✅  Generated: {pw}\n")
                _display(pw)
            except ValueError as e: print(f"Error: {e}\n")

        elif choice == "3":
            pw = input("Enter password to check: ")
            try:
                r = check_breach(pw)
                print(f"\n  {r['message']}  (method: {r['method']})\n")
            except ValueError as e: print(f"Error: {e}\n")

        elif choice == "4":
            pw = input("Enter password: ")
            try:
                r = estimate_crack_time(pw)
                print(f"\n  Key-space  : {r['combinations']:.2e} combinations")
                print(f"  Crack time : {r['human_readable']}")
                print(f"  Assessment : {r['warning']}\n")
            except ValueError as e: print(f"Error: {e}\n")

        else:
            print("Invalid choice. Enter 0–4.\n")


if __name__ == "__main__":
    main()
