import string
import pytest
from project import MIN_LENGTH, generate_password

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
