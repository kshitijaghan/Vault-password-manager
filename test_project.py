import string
import pytest
from project import MIN_LENGTH, check_password_strength, generate_password

def test_generate_password_length():
    for length in [8, 16, 32, 64]:
        password = generate_password(length, True, True, True, True)
        assert len(password) == length

def test_generate_password_includes_requested_types():
    """Each single selected type must appear at least once."""
    upper = generate_password(16, True, False, False, False)
    assert any(c in string.ascii_uppercase for c in upper)

    lower = generate_password(16, False, True, False, False)
    assert any(c in string.ascii_lowercase for c in lower)

    digits = generate_password(16, False, False, True, False)
    assert any(c in string.digits for c in digits)

    symbols = generate_password(16, False, False, False, True)
    assert any(c in string.punctuation for c in symbols)


def test_generate_password_includes_all_when_combined():
    """With all sets on, every type must appear at least once."""
    password = generate_password(16, True, True, True, True)
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.ascii_lowercase for c in password)
    assert any(c in string.digits for c in password)
    assert any(c in string.punctuation for c in password)


def test_generate_password_rejects_short_length():
    """Length below MIN_LENGTH must raise ValueError."""
    with pytest.raises(ValueError):
        generate_password(MIN_LENGTH - 1, True, True, True, True)


def test_generate_password_rejects_no_sets():
    """No character sets selected must raise ValueError."""
    with pytest.raises(ValueError):
        generate_password(16, False, False, False, False)


def test_generate_password_rejects_impossible_length():
    password = generate_password(MIN_LENGTH, True, True, True, True)
    assert len(password) == MIN_LENGTH
    # All four types must still be present at exactly MIN_LENGTH
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.ascii_lowercase for c in password)
    assert any(c in string.digits for c in password)
    assert any(c in string.punctuation for c in password)

def test_check_password_strength_weak():
    """A short password with only lowercase is Weak."""
    result = check_password_strength("abc")
    assert result["label"] == "Weak"
    assert result["score"] <= 2
    assert result["details"]["length_8"] is False
    assert result["details"]["uppercase"] is False
    assert result["details"]["digit"] is False


def test_check_password_strength_strong():
    """A 16-char password with all categories is Very Strong."""
    result = check_password_strength("Abcdefgh12345678!@")
    assert result["label"] == "Very Strong"
    assert result["score"] == 7
    assert all(result["details"].values())


def test_check_password_strength_missing_categories():
    """A long lowercase-only password is not top-tier."""
    result = check_password_strength("abcdefghijklmnop")
    assert result["details"]["lowercase"] is True
    assert result["details"]["uppercase"] is False
    assert result["details"]["digit"] is False
    assert result["details"]["symbol"] is False
    assert result["label"] in ("Weak", "Fair", "Strong")


def test_check_password_strength_advice():
    """Advice mentions the missing categories."""
    result = check_password_strength("abc")
    assert any("8 characters" in a for a in result["advice"])
    assert any("uppercase" in a for a in result["advice"])
    assert any("digit" in a for a in result["advice"])


def test_check_password_strength_regex_symbols():
    """Non-alphanumeric characters are detected as symbols."""
    result = check_password_strength("abcdefgh!")
    assert result["details"]["symbol"] is True


def test_check_password_strength_empty():
    """Empty password scores 0 and is Weak."""
    result = check_password_strength("")
    assert result["score"] == 0
    assert result["label"] == "Weak"
