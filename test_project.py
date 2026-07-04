"""
test_project.py — pytest test suite for CS50P Final Project
Tests check_strength, generate_password, check_breach, estimate_crack_time
"""

import pytest
from project import (
    check_strength,
    generate_password,
    check_breach,
    estimate_crack_time,
)


# ══════════════════════════════════════════════════════════════════════════════
#  Tests for check_strength
# ══════════════════════════════════════════════════════════════════════════════

class TestCheckStrength:

    def test_very_weak_short_password(self):
        """A 3-char lowercase-only password → Very Weak, score < 20."""
        result = check_strength("abc")
        assert result["label"] == "Very Weak"
        assert result["score"] < 20

    def test_very_strong_password(self):
        """A long, diverse password → Very Strong, score >= 80."""
        result = check_strength("X7#mQ2@pL9!rTzWq")
        assert result["score"] >= 80
        assert result["label"] == "Very Strong"

    def test_common_password_penalized(self):
        """'password' must be heavily penalized (score < 40)."""
        result = check_strength("password")
        assert result["score"] < 40
        assert any("commonly" in i.lower() or "breached" in i.lower()
                   for i in result["issues"])

    def test_shannon_entropy_positive(self):
        """Shannon entropy E = L * log2(R) must be > 0 for any valid password."""
        result = check_strength("Hello1!")
        assert result["entropy_bits"] > 0

    def test_entropy_formula_correctness(self):
        """Entropy must equal length * log2(pool_size) within floating-point tolerance."""
        import math
        result = check_strength("abcdefgh")        # 8 lowercase only → R=26
        expected = round(8 * math.log2(26), 2)
        assert result["entropy_bits"] == expected

    def test_pool_size_lowercase_only(self):
        """Only lowercase → pool_size == 26."""
        result = check_strength("abcdefgh")
        assert result["pool_size"] == 26

    def test_pool_size_full_charset(self):
        """All 4 classes present → pool_size == 94."""
        result = check_strength("Abc1!")
        assert result["pool_size"] == 94   # 26+26+10+32

    def test_missing_uppercase_flagged(self):
        """No uppercase → 'uppercase' must appear in issues."""
        result = check_strength("abc123!@#")
        assert any("uppercase" in i.lower() for i in result["issues"])

    def test_missing_digit_flagged(self):
        """No digits → 'digit' must appear in issues."""
        result = check_strength("AbcDef!@#xyz")
        assert any("digit" in i.lower() for i in result["issues"])

    def test_score_clamped_0_to_100(self):
        """Score must always be in [0, 100]."""
        for pw in ["a", "password", "X7#mQ2@pL9!rTzWq", "!!!!!!!!!!!"]:
            r = check_strength(pw)
            assert 0 <= r["score"] <= 100

    def test_return_keys_present(self):
        """All required keys must be in the return dict."""
        result = check_strength("SomePass1!")
        for key in ("score", "label", "entropy_bits", "pool_size", "issues", "tips"):
            assert key in result

    def test_empty_password_raises_value_error(self):
        with pytest.raises(ValueError):
            check_strength("")

    def test_non_string_raises_type_error(self):
        with pytest.raises(TypeError):
            check_strength(12345)  # type: ignore

    def test_repeated_chars_penalized(self):
        """Repeated characters must lower the score."""
        normal   = check_strength("Abc123!@#xyz")
        repeated = check_strength("aaaaaABC123!")
        assert repeated["score"] < normal["score"]


# ══════════════════════════════════════════════════════════════════════════════
#  Tests for generate_password
# ══════════════════════════════════════════════════════════════════════════════

class TestGeneratePassword:

    def test_default_returns_16_chars(self):
        """Default call → 16-character string."""
        assert len(generate_password()) == 16

    def test_custom_length(self):
        """Must match requested length."""
        for n in (4, 8, 20, 32):
            assert len(generate_password(n)) == n

    def test_with_symbols_contains_special(self):
        """use_symbols=True → at least one special char in a batch of results."""
        specials = set("!@#$%^&*()-_=+[]{}|;:,.<>?")
        results  = [generate_password(20, use_symbols=True) for _ in range(50)]
        assert any(any(c in specials for c in pw) for pw in results)

    def test_without_symbols_no_special(self):
        """use_symbols=False → only digits + letters allowed."""
        allowed = set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        for _ in range(30):
            pw = generate_password(16, use_symbols=False)
            assert all(c in allowed for c in pw), f"Unexpected char in: {pw}"

    def test_returns_string(self):
        assert isinstance(generate_password(12, True), str)

    def test_randomness(self):
        """Two calls should (almost certainly) produce different results."""
        assert generate_password(24) != generate_password(24)

    def test_length_too_short_raises(self):
        with pytest.raises(ValueError):
            generate_password(3)

    def test_invalid_length_type_raises(self):
        with pytest.raises(ValueError):
            generate_password("sixteen")  # type: ignore

    def test_invalid_use_symbols_type_raises(self):
        with pytest.raises(ValueError):
            generate_password(16, "yes")  # type: ignore

    def test_generated_password_strength_is_good(self):
        """A generated password (length=20, symbols=True) should score >= 60."""
        for _ in range(10):
            pw = generate_password(20, use_symbols=True)
            assert check_strength(pw)["score"] >= 60


# ══════════════════════════════════════════════════════════════════════════════
#  Tests for check_breach
# ══════════════════════════════════════════════════════════════════════════════

class TestCheckBreach:

    def test_common_password_flagged(self):
        """'password' must be flagged as pwned (local list fallback)."""
        result = check_breach("password")
        assert result["pwned"] is True

    def test_common_password_case_insensitive(self):
        """Check must be case-insensitive in local fallback."""
        result = check_breach("PASSWORD")
        assert result["pwned"] is True

    def test_unique_password_not_flagged(self):
        """A unique password must NOT be flagged."""
        result = check_breach("Xy9#mQ2@pL!rTzWq_UniqueStr99")
        assert result["pwned"] is False

    def test_return_keys_present(self):
        """All required keys must exist."""
        result = check_breach("hello")
        for key in ("pwned", "count", "method", "message"):
            assert key in result

    def test_message_is_non_empty_string(self):
        result = check_breach("monkey")
        assert isinstance(result["message"], str)
        assert len(result["message"]) > 0

    def test_count_is_int(self):
        result = check_breach("test")
        assert isinstance(result["count"], int)

    def test_another_common_password(self):
        """'123456' must also be detected."""
        assert check_breach("123456")["pwned"] is True

    def test_empty_password_raises(self):
        with pytest.raises(ValueError):
            check_breach("")

    def test_non_string_raises(self):
        with pytest.raises(TypeError):
            check_breach(None)  # type: ignore


# ══════════════════════════════════════════════════════════════════════════════
#  Tests for estimate_crack_time  (bonus function)
# ══════════════════════════════════════════════════════════════════════════════

class TestEstimateCrackTime:

    def test_short_password_cracks_fast(self):
        """A 3-char lowercase password must crack in < 1 hour."""
        assert estimate_crack_time("abc")["seconds"] < 3_600

    def test_long_password_very_slow(self):
        """A 20-char complex password must take > 1 million years."""
        r = estimate_crack_time("X7#mQ2@pL9!rTzWq99!!")
        assert r["seconds"] > 31_536_000 * 1_000_000

    def test_return_keys_present(self):
        r = estimate_crack_time("Pass1!")
        for k in ("combinations", "seconds", "human_readable", "warning"):
            assert k in r

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            estimate_crack_time("")

    def test_non_string_raises(self):
        with pytest.raises(TypeError):
            estimate_crack_time(999)  # type: ignore
