import secrets
import string
import re
from datetime import date
import json
import os
from pathlib import Path
import base64
import getpass
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MIN_LENGTH = 8
VAULT_DIR = Path("vault_data")
VAULT_FILE = VAULT_DIR / "vault.json"
VAULT_DIR = Path("vault_data")
VAULT_FILE = VAULT_DIR / "vault.enc"  # changed from vault.json
SALT_LENGTH = 16
PBKDF2_ITERATIONS = 100_000

class Credential:
    """Represents one saved account credential."""

    def __init__(
        self,
        website: str,
        username: str,
        password: str,
        category: str = "General",
        created: str | None = None,
        updated: str | None = None,
    ) -> None:
        self.website = website
        self.username = username
        self.password = password
        self.category = category
        today = date.today().isoformat()
        self.created = created if created is not None else today
        self.updated = updated if updated is not None else today

    @property
    def identity(self) -> tuple[str, str]:
        """Return the (website, username) pair that uniquely identifies this credential."""
        return (self.website.lower(), self.username.lower())

    def to_dict(self) -> dict:
        """Return a JSON-friendly dict representation."""
        return {
            "website": self.website,
            "username": self.username,
            "password": self.password,
            "category": self.category,
            "created": self.created,
            "updated": self.updated,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Credential":
        """Reconstruct a Credential from a dict (e.g. parsed JSON)."""
        return cls(
            website=data["website"],
            username=data["username"],
            password=data["password"],
            category=data.get("category", "General"),
            created=data.get("created"),
            updated=data.get("updated"),
        )

    def __repr__(self) -> str:
        return (
            f"Credential(website={self.website!r}, "
            f"username={self.username!r}, "
            f"category={self.category!r})"
        )

class PasswordManager:
    """In-memory manager for Credential objects.

    Provides the OOP API. The module-level functions
    (add_credential, search_credential, etc.) remain available
    as the function-based API and are used by the tests.
    """

    def __init__(self) -> None:
        self.credentials: list[Credential] = []

    def add(
        self,
        website: str,
        username: str,
        password: str,
        category: str = "General",
    ) -> Credential:
        """Add a new credential. Raises ValueError on invalid or duplicate."""
        if not validate_credential(website, username, password):
            raise ValueError("Invalid credential fields.")
        if self.find(website, username) is not None:
            raise ValueError(
                f"Credential for {website} / {username} already exists."
            )
        cred = Credential(website, username, password, category)
        self.credentials.append(cred)
        return cred

    def find(
        self,
        website: str | None = None,
        username: str | None = None,
    ) -> Credential | None:
        """Find a credential by (website, username), case-insensitive."""
        for cred in self.credentials:
            if website is not None and cred.website.lower() != website.lower():
                continue
            if username is not None and cred.username.lower() != username.lower():
                continue
            return cred
        return None

    def list_safe(self) -> list[dict]:
        """Return dicts for display without passwords."""
        return [
            {
                "website": c.website,
                "username": c.username,
                "category": c.category,
                "created": c.created,
                "updated": c.updated,
            }
            for c in self.credentials
        ]

    def update(
        self,
        website: str,
        username: str,
        new_username: str | None = None,
        new_password: str | None = None,
        new_category: str | None = None,
    ) -> Credential:
        """Update an existing credential. Raises ValueError if not found."""
        cred = self.find(website, username)
        if cred is None:
            raise ValueError(f"No credential found for {website} / {username}.")

        if new_username is not None and new_username.lower() != cred.username.lower():
            if self.find(website, new_username) is not None:
                raise ValueError(
                    f"Username {new_username} already exists for {website}."
                )
            cred.username = new_username

        if new_password is not None:
            if not new_password:
                raise ValueError("Password cannot be empty.")
            cred.password = new_password

        if new_category is not None:
            cred.category = new_category

        cred.updated = date.today().isoformat()
        return cred

    def delete(self, website: str, username: str) -> bool:
        """Remove a credential. Returns True if removed."""
        cred = self.find(website, username)
        if cred is None:
            return False
        self.credentials.remove(cred)
        return True

    def reveal(self, website: str, username: str) -> str | None:
        """Return the plaintext password, or None if not found."""
        cred = self.find(website, username)
        return cred.password if cred is not None else None

    def all(self) -> list[Credential]:
        """Return the underlying list of Credential objects."""
        return self.credentials

    def __len__(self) -> int:
        return len(self.credentials)

class PasswordGenerator:
    """Thin OOP wrapper around generate_password and check_password_strength."""

    def generate(
        self,
        length: int = 16,
        use_upper: bool = True,
        use_lower: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
    ) -> str:
        return generate_password(
            length, use_upper, use_lower, use_digits, use_symbols
        )

    def check_strength(self, password: str) -> dict:
        return check_password_strength(password)

def save_vault(manager: PasswordManager, path: Path = VAULT_FILE) -> None:
    """Save the manager's credentials to a JSON file atomically.

    Creates the parent directory if it doesn't exist.
    Writes to a temp file first, then replaces the target,
    so an interrupted save never destroys the previous vault.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "version": 1,
        "credentials": [c.to_dict() for c in manager.all()],
    }

    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, path)


def load_vault(path: Path = VAULT_FILE) -> PasswordManager:
    """Load a vault from a JSON file into a PasswordManager.

    Raises FileNotFoundError if the file does not exist.
    Raises ValueError if the file is not valid JSON or has an
    unexpected structure.
    """
    path = Path(path)
    with open(path, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Vault file is corrupted: {e}") from e

    if not isinstance(data, dict) or "credentials" not in data:
        raise ValueError("Vault file has an unexpected structure.")

    manager = PasswordManager()
    for item in data["credentials"]:
        manager.credentials.append(Credential.from_dict(item))
    return manager


def vault_exists(path: Path = VAULT_FILE) -> bool:
    """Return True if the vault file exists."""
    return Path(path).is_file()

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a master password and salt.

    Uses PBKDF2HMAC with SHA256, 32-byte output, 100,000 iterations.
    Returns a URL-safe base64-encoded key suitable for Fernet.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    raw_key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


def encrypt_vault(manager: PasswordManager, master_password: str) -> bytes:
    """Encrypt the manager's credentials into a binary blob.

    Format: salt (16 bytes) + Fernet token.
    Generates a fresh random salt each time.
    """
    salt = os.urandom(SALT_LENGTH)
    key = derive_key(master_password, salt)
    fernet = Fernet(key)

    data = {
        "version": 1,
        "credentials": [c.to_dict() for c in manager.all()],
    }
    plaintext = json.dumps(data).encode("utf-8")
    ciphertext = fernet.encrypt(plaintext)
    return salt + ciphertext


def decrypt_vault(blob: bytes, master_password: str) -> PasswordManager:
    """Decrypt a vault blob into a PasswordManager.

    Raises ValueError if the master password is wrong or the
    ciphertext has been tampered with.
    """
    if len(blob) < SALT_LENGTH + 1:
        raise ValueError("Vault data is too short or corrupted.")

    salt = blob[:SALT_LENGTH]
    ciphertext = blob[SALT_LENGTH:]

    key = derive_key(master_password, salt)
    fernet = Fernet(key)

    try:
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken as e:
        raise ValueError("Wrong master password or corrupted vault.") from e

    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ValueError("Decrypted data is not valid JSON.") from e

    if not isinstance(data, dict) or "credentials" not in data:
        raise ValueError("Vault data has unexpected structure.")

    manager = PasswordManager()
    for item in data["credentials"]:
        manager.credentials.append(Credential.from_dict(item))
    return manager


def save_encrypted_vault(
    manager: PasswordManager,
    master_password: str,
    path: Path = VAULT_FILE,
) -> None:
    """Encrypt and save the vault atomically."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = encrypt_vault(manager, master_password)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with open(tmp_path, "wb") as f:
        f.write(blob)
    os.replace(tmp_path, path)


def load_encrypted_vault(
    master_password: str,
    path: Path = VAULT_FILE,
) -> PasswordManager:
    """Load and decrypt a vault file.

    Raises FileNotFoundError if the file doesn't exist.
    Raises ValueError if decryption fails.
    """
    path = Path(path)
    with open(path, "rb") as f:
        blob = f.read()
    return decrypt_vault(blob, master_password)


def prompt_master_password(confirm: bool = False) -> str:
    """Prompt for the master password using getpass.

    If confirm=True, ask twice and verify they match.
    Raises ValueError on mismatch or empty password.
    """
    password = getpass.getpass("Master password: ")
    if not password:
        raise ValueError("Master password cannot be empty.")
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if password != again:
            raise ValueError("Passwords did not match.")
    return password

def generate_security_report(manager: PasswordManager) -> dict:
    """Analyze credentials and return a security report dict.

    Returns:
      {
        "total": int,
        "weak": int,
        "strong": int,
        "reused": int,
        "reused_accounts": list[tuple[str, str]],  # (website, username)
        "weak_accounts": list[tuple[str, str]],
        "stale": int,
        "stale_accounts": list[tuple[str, str]],
        "by_category": dict[str, int],
        "needs_attention": bool,
        "summary": str,
      }
    """
    from datetime import date

    total = len(manager)
    weak_accounts = []
    strong_accounts = []
    stale_accounts = []
    by_category: dict[str, int] = {}

    # Collect password -> list of accounts (for reuse detection)
    password_map: dict[str, list[tuple[str, str]]] = {}

    today = date.today()

    for cred in manager.all():
        # Category count
        cat = cred.category or "General"
        by_category[cat] = by_category.get(cat, 0) + 1

        # Strength check
        result = check_password_strength(cred.password)
        if result["label"] in ("Weak", "Fair"):
            weak_accounts.append((cred.website, cred.username))
        else:
            strong_accounts.append((cred.website, cred.username))

        # Password reuse tracking
        password_map.setdefault(cred.password, []).append(
            (cred.website, cred.username)
        )

        # Stale check: updated more than 90 days ago
        try:
            updated_date = date.fromisoformat(cred.updated)
            if (today - updated_date).days > 90:
                stale_accounts.append((cred.website, cred.username))
        except (ValueError, TypeError):
            pass  # malformed date - skip stale check

    # Reused: passwords appearing in 2+ credentials
    reused_accounts: list[tuple[str, str]] = []
    for pw, accounts in password_map.items():
        if len(accounts) >= 2:
            reused_accounts.extend(accounts)

    weak_count = len(weak_accounts)
    strong_count = len(strong_accounts)
    reused_count = len(reused_accounts)
    stale_count = len(stale_accounts)
    needs_attention = bool(weak_accounts or reused_accounts or stale_accounts)

    if total == 0:
        summary = "No accounts saved yet."
    elif needs_attention:
        summary = "Some saved accounts need attention."
    else:
        summary = "All accounts look good."

    return {
        "total": total,
        "weak": weak_count,
        "strong": strong_count,
        "reused": reused_count,
        "reused_accounts": reused_accounts,
        "weak_accounts": weak_accounts,
        "stale": stale_count,
        "stale_accounts": stale_accounts,
        "by_category": by_category,
        "needs_attention": needs_attention,
        "summary": summary,
    }


def format_security_report(report: dict) -> str:
    """Format a security report dict as a printable string."""
    lines = []
    lines.append("=" * 40)
    lines.append("        VAULT SECURITY REPORT")
    lines.append("=" * 40)
    lines.append("")
    lines.append(f"Total accounts:       {report['total']:>3}")
    lines.append(f"Weak passwords:       {report['weak']:>3}")
    lines.append(f"Strong passwords:     {report['strong']:>3}")
    lines.append(f"Reused passwords:     {report['reused']:>3}")
    lines.append(f"Stale passwords:      {report['stale']:>3}")
    lines.append("")

    if report["by_category"]:
        lines.append("Accounts by category:")
        for cat, count in sorted(report["by_category"].items()):
            lines.append(f"  {cat:<20} {count}")
        lines.append("")

    if report["weak_accounts"]:
        lines.append("Weak accounts:")
        for website, username in report["weak_accounts"]:
            lines.append(f"  - {website} ({username})")
        lines.append("")

    if report["reused_accounts"]:
        lines.append("Reused password accounts:")
        for website, username in report["reused_accounts"]:
            lines.append(f"  - {website} ({username})")
        lines.append("")

    if report["stale_accounts"]:
        lines.append("Passwords not updated in 90+ days:")
        for website, username in report["stale_accounts"]:
            lines.append(f"  - {website} ({username})")
        lines.append("")

    lines.append("Security summary:")
    lines.append(report["summary"])
    lines.append("=" * 40)
    return "\n".join(lines)

def generate_password(
    length: int,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_symbols: bool,
) -> str:

    selected = []
    if use_upper:
        selected.append(string.ascii_uppercase)
    if use_lower:
        selected.append(string.ascii_lowercase)
    if use_digits:
        selected.append(string.digits)
    if use_symbols:
        selected.append(string.punctuation)

    if not selected:
        raise ValueError("At least one character type must be selected.")

    if length < MIN_LENGTH:
        raise ValueError(f"Password length must be at least {MIN_LENGTH}.")

    if length < len(selected):
        raise ValueError(
            f"Length {length} is too small to include one character "
            f"from each of the {len(selected)} selected sets."
        )

    password_chars = []
    for charset in selected:
        password_chars.append(secrets.choice(charset))

    combined = "".join(selected)
    remaining = length - len(password_chars)
    for _ in range(remaining):
        password_chars.append(secrets.choice(combined))

    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)

def check_password_strength(password: str) -> dict:
    """Assess password strength with a transparent scoring system.

    Returns a dict:
      {
        "score": int (0-7),
        "label": "Weak" | "Fair" | "Strong" | "Very Strong",
        "details": {
            "length_8": bool,
            "length_12": bool,
            "length_16": bool,
            "uppercase": bool,
            "lowercase": bool,
            "digit": bool,
            "symbol": bool,
        },
        "advice": list[str],   # human-readable suggestions
      }
    """
    length = len(password)

    details = {
        "length_8": length >= 8,
        "length_12": length >= 12,
        "length_16": length >= 16,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
    }

    score = sum(1 for passed in details.values() if passed)

    if score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Fair"
    elif score <= 6:
        label = "Strong"
    else:
        label = "Very Strong"

    advice = []
    if not details["length_8"]:
        advice.append("Use at least 8 characters.")
    elif not details["length_12"]:
        advice.append("Consider using 12 or more characters.")
    elif not details["length_16"]:
        advice.append("16+ characters is even stronger.")
    if not details["uppercase"]:
        advice.append("Add an uppercase letter.")
    if not details["lowercase"]:
        advice.append("Add a lowercase letter.")
    if not details["digit"]:
        advice.append("Add a digit.")
    if not details["symbol"]:
        advice.append("Add a symbol (e.g. !@#$%).")

    return {
        "score": score,
        "label": label,
        "details": details,
        "advice": advice,
    }

def validate_credential(website: str, username: str, password: str) -> bool:
    """Return True if the credential fields are valid.

    Rules:
      - website must be non-empty and look like a domain
        (letters/digits/hyphens + a dot + a TLD of 2+ letters).
      - username must be non-empty.
      - password must be non-empty.
    """
    if not website or not username or not password:
        return False
    domain_pattern = r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"
    return bool(re.search(domain_pattern, website))


def add_credential(
    vault: list[dict],
    website: str,
    username: str,
    password: str,
    category: str = "General",
) -> dict:
    """Add a new credential to the vault.

    Raises ValueError if validation fails or a credential with
    the same (website, username) already exists.
    Returns the newly created credential dict.
    """
    if not validate_credential(website, username, password):
        raise ValueError("Invalid credential fields.")

    if search_credential(vault, website, username) is not None:
        raise ValueError(
            f"Credential for {website} / {username} already exists."
        )

    today = date.today().isoformat()
    credential = {
        "website": website,
        "username": username,
        "password": password,
        "category": category,
        "created": today,
        "updated": today,
    }
    vault.append(credential)
    return credential


def search_credential(
    vault: list[dict],
    website: str | None = None,
    username: str | None = None,
) -> dict | None:
    """Find a credential by (website, username), case-insensitive.

    Returns the matching dict, or None if not found.
    If only one field is given, match on that field alone.
    """
    for cred in vault:
        website_match = (
            website is None
            or cred["website"].lower() == website.lower()
        )
        username_match = (
            username is None
            or cred["username"].lower() == username.lower()
        )
        if website_match and username_match:
            return cred
    return None


def view_credentials(vault: list[dict]) -> list[dict]:
    """Return a list of credentials safe to display.

    Passwords are replaced with a masked placeholder so the
    caller can show account names without revealing secrets.
    """
    return [
        {
            "website": c["website"],
            "username": c["username"],
            "category": c["category"],
            "created": c["created"],
            "updated": c["updated"],
        }
        for c in vault
    ]


def update_credential(
    vault: list[dict],
    website: str,
    username: str,
    new_username: str | None = None,
    new_password: str | None = None,
    new_category: str | None = None,
) -> dict:
    """Update an existing credential.

    Raises ValueError if not found or if a new_username would
    collide with another existing credential on the same website.
    Returns the updated credential dict.
    """
    cred = search_credential(vault, website, username)
    if cred is None:
        raise ValueError(
            f"No credential found for {website} / {username}."
        )

    if new_username is not None:
        if new_username != cred["username"]:
            if search_credential(vault, website, new_username) is not None:
                raise ValueError(
                    f"Username {new_username} already exists for {website}."
                )
            cred["username"] = new_username

    if new_password is not None:
        if not new_password:
            raise ValueError("Password cannot be empty.")
        cred["password"] = new_password

    if new_category is not None:
        cred["category"] = new_category

    cred["updated"] = date.today().isoformat()
    return cred


def delete_credential(
    vault: list[dict],
    website: str,
    username: str,
) -> bool:
    """Remove a credential. Returns True if removed, False if not found."""
    cred = search_credential(vault, website, username)
    if cred is None:
        return False
    vault.remove(cred)
    return True


def reveal_credential(
    vault: list[dict],
    website: str,
    username: str,
) -> str | None:
    """Return the plaintext password for a credential, or None.

    The menu layer is responsible for confirming with the user
    before calling this. This function is intentionally pure so
    it can be tested without a console.
    """
    cred = search_credential(vault, website, username)
    if cred is None:
        return None
    return cred["password"]
