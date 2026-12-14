import string
import pytest
from project import (
    MIN_LENGTH,
    Credential,
    PasswordGenerator,
    PasswordManager,
    add_credential,
    check_password_strength,
    decrypt_vault,
    delete_credential,
    derive_key,
    encrypt_vault,
    format_security_report,
    generate_password,
    generate_security_report,
    load_encrypted_vault,
    load_vault,
    prompt_master_password,
    reveal_credential,
    save_encrypted_vault,
    save_vault,
    search_credential,
    update_credential,
    validate_credential,
    vault_exists,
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

def test_credential_to_dict_and_back():
    c = Credential("github.com", "alice", "S3cret!", category="Dev")
    d = c.to_dict()
    assert d["website"] == "github.com"
    assert d["username"] == "alice"
    assert d["password"] == "S3cret!"
    assert d["category"] == "Dev"
    c2 = Credential.from_dict(d)
    assert c2.website == c.website
    assert c2.username == c.username
    assert c2.password == c.password
    assert c2.category == c.category


def test_credential_repr_hides_password():
    c = Credential("github.com", "alice", "S3cret!")
    r = repr(c)
    assert "S3cret!" not in r
    assert "github.com" in r


def test_credential_identity_is_case_insensitive():
    c = Credential("GitHub.com", "Alice", "pw")
    assert c.identity == ("github.com", "alice")


def test_manager_add_and_find():
    m = PasswordManager()
    cred = m.add("github.com", "alice", "pw")
    assert len(m) == 1
    assert m.find("github.com", "alice") is cred
    assert m.find("GITHUB.COM", "ALICE") is cred


def test_manager_rejects_duplicate():
    m = PasswordManager()
    m.add("github.com", "alice", "pw1")
    with pytest.raises(ValueError):
        m.add("github.com", "alice", "pw2")


def test_manager_list_safe_hides_password():
    m = PasswordManager()
    m.add("github.com", "alice", "S3cret!")
    safe = m.list_safe()
    assert len(safe) == 1
    assert "password" not in safe[0]


def test_manager_update_and_delete():
    m = PasswordManager()
    m.add("github.com", "alice", "oldpw")
    updated = m.update("github.com", "alice", new_password="newpw")
    assert updated.password == "newpw"
    assert m.reveal("github.com", "alice") == "newpw"
    assert m.delete("github.com", "alice") is True
    assert m.delete("github.com", "alice") is False
    assert len(m) == 0


def test_manager_update_username_collision():
    m = PasswordManager()
    m.add("github.com", "alice", "pw")
    m.add("github.com", "bob", "pw")
    with pytest.raises(ValueError):
        m.update("github.com", "alice", new_username="bob")


def test_password_generator_class():
    gen = PasswordGenerator()
    pw = gen.generate(20, True, True, True, True)
    assert len(pw) == 20
    result = gen.check_strength(pw)
    assert "score" in result
    assert "label" in result

def test_save_and_load_vault_roundtrip(tmp_path):
    path = tmp_path / "vault.json"
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    m.add("gitlab.com", "bob", "dummy-pw2")
    save_vault(m, path)

    assert path.exists()
    loaded = load_vault(path)
    assert len(loaded) == 2
    assert loaded.find("github.com", "alice").password == "dummy-pw"
    assert loaded.find("gitlab.com", "bob").password == "dummy-pw2"


def test_save_creates_directory(tmp_path):
    nested = tmp_path / "sub" / "vault.json"
    m = PasswordManager()
    m.add("github.com", "alice", "pw")
    save_vault(m, nested)
    assert nested.exists()


def test_load_missing_file_raises(tmp_path):
    path = tmp_path / "nope.json"
    with pytest.raises(FileNotFoundError):
        load_vault(path)


def test_load_corrupted_json_raises_value_error(tmp_path):
    path = tmp_path / "vault.json"
    path.write_text("not valid json {", encoding="utf-8")
    with pytest.raises(ValueError):
        load_vault(path)


def test_load_wrong_structure_raises(tmp_path):
    path = tmp_path / "vault.json"
    path.write_text('{"foo": "bar"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_vault(path)


def test_vault_exists(tmp_path):
    path = tmp_path / "vault.json"
    assert vault_exists(path) is False
    path.write_text("{}", encoding="utf-8")
    assert vault_exists(path) is True


def test_save_is_atomic_no_tmp_left_behind(tmp_path):
    path = tmp_path / "vault.json"
    m = PasswordManager()
    m.add("github.com", "alice", "pw")
    save_vault(m, path)
    # No .tmp file should remain
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []

def test_derive_key_is_deterministic():
    """Same password + salt -> same key."""
    salt = b"0" * 16
    k1 = derive_key("master", salt)
    k2 = derive_key("master", salt)
    assert k1 == k2


def test_derive_key_differs_with_different_salt():
    """Different salt -> different key."""
    k1 = derive_key("master", b"0" * 16)
    k2 = derive_key("master", b"1" * 16)
    assert k1 != k2


def test_derive_key_differs_with_different_password():
    salt = b"0" * 16
    k1 = derive_key("master1", salt)
    k2 = derive_key("master2", salt)
    assert k1 != k2


def test_encrypt_decrypt_roundtrip():
    """Encrypt then decrypt with the same password returns the data."""
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    blob = encrypt_vault(m, "master-pw")
    loaded = decrypt_vault(blob, "master-pw")
    assert len(loaded) == 1
    assert loaded.find("github.com", "alice").password == "dummy-pw"


def test_decrypt_wrong_password_raises():
    """Wrong master password must raise ValueError."""
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    blob = encrypt_vault(m, "correct-pw")
    with pytest.raises(ValueError):
        decrypt_vault(blob, "wrong-pw")


def test_decrypt_tampered_ciphertext_raises():
    """Tampered ciphertext must raise ValueError."""
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    blob = encrypt_vault(m, "master-pw")
    # Flip a byte in the ciphertext portion
    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(ValueError):
        decrypt_vault(bytes(tampered), "master-pw")


def test_decrypt_truncated_blob_raises():
    """Too-short blob must raise ValueError."""
    with pytest.raises(ValueError):
        decrypt_vault(b"short", "master-pw")


def test_save_and_load_encrypted_vault(tmp_path):
    """Full save/load roundtrip through the file system."""
    path = tmp_path / "vault.enc"
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    save_encrypted_vault(m, "master-pw", path)

    assert path.exists()
    loaded = load_encrypted_vault("master-pw", path)
    assert len(loaded) == 1
    assert loaded.find("github.com", "alice").password == "dummy-pw"


def test_load_encrypted_vault_wrong_password(tmp_path):
    path = tmp_path / "vault.enc"
    m = PasswordManager()
    m.add("github.com", "alice", "dummy-pw")
    save_encrypted_vault(m, "correct-pw", path)
    with pytest.raises(ValueError):
        load_encrypted_vault("wrong-pw", path)


def test_encrypted_file_does_not_contain_plaintext(tmp_path):
    """The saved file must not contain the plaintext password."""
    path = tmp_path / "vault.enc"
    m = PasswordManager()
    m.add("github.com", "alice", "SUPER_SECRET_PW")
    save_encrypted_vault(m, "master-pw", path)
    raw = path.read_bytes()
    assert b"SUPER_SECRET_PW" not in raw
    assert b"github.com" not in raw


def test_load_encrypted_vault_missing_file(tmp_path):
    path = tmp_path / "nope.enc"
    with pytest.raises(FileNotFoundError):
        load_encrypted_vault("master-pw", path)

def test_security_report_empty_vault():
    m = PasswordManager()
    report = generate_security_report(m)
    assert report["total"] == 0
    assert report["weak"] == 0
    assert report["reused"] == 0
    assert report["summary"] == "No accounts saved yet."
    assert report["needs_attention"] is False


def test_security_report_weak_detection():
    m = PasswordManager()
    m.add("github.com", "alice", "abc")   # very weak
    m.add("gitlab.com", "bob", "Abcdefgh12345678!@")  # very strong
    report = generate_security_report(m)
    assert report["total"] == 2
    assert report["weak"] == 1
    assert report["strong"] == 1
    assert ("github.com", "alice") in report["weak_accounts"]
    assert report["needs_attention"] is True


def test_security_report_reused_detection():
    m = PasswordManager()
    m.add("github.com", "alice", "SharedPass123!")
    m.add("gitlab.com", "bob", "SharedPass123!")
    m.add("bitbucket.org", "carol", "UniquePass456!")
    report = generate_security_report(m)
    assert report["reused"] == 2  # two accounts share a password
    assert ("github.com", "alice") in report["reused_accounts"]
    assert ("gitlab.com", "bob") in report["reused_accounts"]


def test_security_report_category_counts():
    m = PasswordManager()
    m.add("github.com", "alice", "Abcdefgh12345678!@", category="Development")
    m.add("gitlab.com", "bob", "Abcdefgh12345678!@", category="Development")
    m.add("bank.com", "carol", "Abcdefgh12345678!@", category="Finance")
    report = generate_security_report(m)
    assert report["by_category"]["Development"] == 2
    assert report["by_category"]["Finance"] == 1


def test_security_report_stale_detection():
    m = PasswordManager()
    cred = m.add("github.com", "alice", "Abcdefgh12345678!@")
    cred.updated = "2020-01-01"  # ancient
    report = generate_security_report(m)
    assert report["stale"] == 1
    assert ("github.com", "alice") in report["stale_accounts"]


def test_security_report_format_hides_passwords():
    """The formatted report must not contain any password."""
    m = PasswordManager()
    m.add("github.com", "alice", "WEAK")
    report = generate_security_report(m)
    formatted = format_security_report(report)
    assert "WEAK" not in formatted
    assert "github.com" in formatted
    assert "alice" in formatted


def test_security_report_format_contains_summary():
    m = PasswordManager()
    m.add("github.com", "alice", "Abcdefgh12345678!@")
    report = generate_security_report(m)
    formatted = format_security_report(report)
    assert "SECURITY REPORT" in formatted
    assert report["summary"] in formatted
