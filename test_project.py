import string
import pytest
from project import (
    MIN_LENGTH,
    add_credential,
    check_password_strength,
    delete_credential,
    generate_password,
    reveal_credential,
    search_credential,
    update_credential,
    validate_credential,
    view_credentials,
)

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

def test_validate_credential_valid():
    assert validate_credential("github.com", "user@example.com", "pw") is True


def test_validate_credential_invalid():
    assert validate_credential("", "user", "pw") is False
    assert validate_credential("not a domain", "user", "pw") is False
    assert validate_credential("github.com", "", "pw") is False
    assert validate_credential("github.com", "user", "") is False
    assert validate_credential("localhost", "user", "pw") is False


def test_add_credential_and_search():
    vault = []
    cred = add_credential(vault, "github.com", "alice", "S3cret!")
    assert cred["website"] == "github.com"
    assert len(vault) == 1
    found = search_credential(vault, "github.com", "alice")
    assert found is cred
    assert search_credential(vault, "GITHUB.COM", "ALICE") is cred


def test_add_credential_rejects_duplicate():
    vault = []
    add_credential(vault, "github.com", "alice", "pw1")
    with pytest.raises(ValueError):
        add_credential(vault, "github.com", "alice", "pw2")


def test_add_credential_rejects_invalid():
    vault = []
    with pytest.raises(ValueError):
        add_credential(vault, "not a domain", "alice", "pw")


def test_search_credential_by_website_only():
    vault = []
    add_credential(vault, "github.com", "alice", "pw")
    add_credential(vault, "gitlab.com", "bob", "pw")
    assert search_credential(vault, "github.com")["username"] == "alice"


def test_search_credential_not_found():
    vault = []
    add_credential(vault, "github.com", "alice", "pw")
    assert search_credential(vault, "github.com", "bob") is None


def test_view_credentials_hides_password():
    vault = []
    add_credential(vault, "github.com", "alice", "S3cret!")
    view = view_credentials(vault)
    assert len(view) == 1
    assert "password" not in view[0]
    assert view[0]["website"] == "github.com"


def test_update_credential_password():
    vault = []
    add_credential(vault, "github.com", "alice", "oldpw")
    updated = update_credential(vault, "github.com", "alice", new_password="newpw")
    assert updated["password"] == "newpw"
    assert search_credential(vault, "github.com", "alice")["password"] == "newpw"


def test_update_credential_username_collision():
    vault = []
    add_credential(vault, "github.com", "alice", "pw")
    add_credential(vault, "github.com", "bob", "pw")
    with pytest.raises(ValueError):
        update_credential(vault, "github.com", "alice", new_username="bob")


def test_update_credential_not_found():
    vault = []
    with pytest.raises(ValueError):
        update_credential(vault, "github.com", "ghost", new_password="pw")


def test_delete_credential():
    vault = []
    add_credential(vault, "github.com", "alice", "pw")
    assert delete_credential(vault, "github.com", "alice") is True
    assert delete_credential(vault, "github.com", "alice") is False
    assert len(vault) == 0


def test_reveal_credential():
    vault = []
    add_credential(vault, "github.com", "alice", "S3cret!")
    assert reveal_credential(vault, "github.com", "alice") == "S3cret!"
    assert reveal_credential(vault, "github.com", "ghost") is None
