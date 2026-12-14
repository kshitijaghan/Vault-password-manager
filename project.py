"""Vault — Personal Password Manager. CS50P final project."""

import base64
import getpass
import json
import os
import re
import secrets
import string
from datetime import date
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MIN_LENGTH = 8
VAULT_DIR = Path("vault_data")
VAULT_FILE = VAULT_DIR / "vault.enc"
SALT_LENGTH = 16
PBKDF2_ITERATIONS = 100_000


# ---------------------------------------------------------------------------
# Password generation and strength (top-level functions — required by CS50P)
# ---------------------------------------------------------------------------

def generate_password(
    length: int,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_symbols: bool,
) -> str:
    """Generate a cryptographically secure random password."""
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
    """Assess password strength with a transparent scoring system."""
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
    """Return True if the credential fields are valid."""
    if not website or not username or not password:
        return False
    domain_pattern = r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"
    return bool(re.search(domain_pattern, website))


# ---------------------------------------------------------------------------
# Dict-based credential API (used by tests + as the canonical function API)
# ---------------------------------------------------------------------------

def add_credential(
    vault: list[dict],
    website: str,
    username: str,
    password: str,
    category: str = "General",
) -> dict:
    """Add a new credential to the vault (dict-based API)."""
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
    """Find a credential by (website, username), case-insensitive."""
    for cred in vault:
        website_match = (
            website is None or cred["website"].lower() == website.lower()
        )
        username_match = (
            username is None or cred["username"].lower() == username.lower()
        )
        if website_match and username_match:
            return cred
    return None


def view_credentials(vault: list[dict]) -> list[dict]:
    """Return a list of credentials safe to display (no passwords)."""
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
    """Update an existing credential (dict-based API)."""
    cred = search_credential(vault, website, username)
    if cred is None:
        raise ValueError(f"No credential found for {website} / {username}.")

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
    vault: list[dict], website: str, username: str
) -> bool:
    """Remove a credential. Returns True if removed, False if not found."""
    cred = search_credential(vault, website, username)
    if cred is None:
        return False
    vault.remove(cred)
    return True


def reveal_credential(
    vault: list[dict], website: str, username: str
) -> str | None:
    """Return the plaintext password for a credential, or None."""
    cred = search_credential(vault, website, username)
    return cred["password"] if cred is not None else None


# ---------------------------------------------------------------------------
# OOP layer
# ---------------------------------------------------------------------------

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
        return (self.website.lower(), self.username.lower())

    def to_dict(self) -> dict:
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
    """In-memory manager for Credential objects."""

    def __init__(self) -> None:
        self.credentials: list[Credential] = []

    def add(
        self,
        website: str,
        username: str,
        password: str,
        category: str = "General",
    ) -> Credential:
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
        for cred in self.credentials:
            if website is not None and cred.website.lower() != website.lower():
                continue
            if username is not None and cred.username.lower() != username.lower():
                continue
            return cred
        return None

    def list_safe(self) -> list[dict]:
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
        cred = self.find(website, username)
        if cred is None:
            return False
        self.credentials.remove(cred)
        return True

    def reveal(self, website: str, username: str) -> str | None:
        cred = self.find(website, username)
        return cred.password if cred is not None else None

    def all(self) -> list[Credential]:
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


# ---------------------------------------------------------------------------
# JSON storage (plaintext — used for tests / non-encrypted experiments)
# ---------------------------------------------------------------------------

def save_vault(manager: PasswordManager, path: Path = VAULT_FILE) -> None:
    """Save the manager's credentials to a JSON file atomically."""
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
    """Load a vault from a JSON file into a PasswordManager."""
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


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a master password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    raw_key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


def encrypt_vault(manager: PasswordManager, master_password: str) -> bytes:
    """Encrypt the manager's credentials into a binary blob."""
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
    """Decrypt a vault blob into a PasswordManager."""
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
    """Load and decrypt a vault file."""
    path = Path(path)
    with open(path, "rb") as f:
        blob = f.read()
    return decrypt_vault(blob, master_password)


def prompt_master_password(confirm: bool = False) -> str:
    """Prompt for the master password using getpass."""
    password = getpass.getpass("Master password: ")
    if not password:
        raise ValueError("Master password cannot be empty.")
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if password != again:
            raise ValueError("Passwords did not match.")
    return password


# ---------------------------------------------------------------------------
# Security report
# ---------------------------------------------------------------------------

def generate_security_report(manager: PasswordManager) -> dict:
    """Analyze credentials and return a security report dict."""
    total = len(manager)
    weak_accounts = []
    strong_accounts = []
    stale_accounts = []
    by_category: dict[str, int] = {}
    password_map: dict[str, list[tuple[str, str]]] = {}
    today = date.today()

    for cred in manager.all():
        cat = cred.category or "General"
        by_category[cat] = by_category.get(cat, 0) + 1

        result = check_password_strength(cred.password)
        if result["label"] in ("Weak", "Fair"):
            weak_accounts.append((cred.website, cred.username))
        else:
            strong_accounts.append((cred.website, cred.username))

        password_map.setdefault(cred.password, []).append(
            (cred.website, cred.username)
        )

        try:
            updated_date = date.fromisoformat(cred.updated)
            if (today - updated_date).days > 90:
                stale_accounts.append((cred.website, cred.username))
        except (ValueError, TypeError):
            pass

    reused_accounts: list[tuple[str, str]] = []
    for pw, accounts in password_map.items():
        if len(accounts) >= 2:
            reused_accounts.extend(accounts)

    needs_attention = bool(weak_accounts or reused_accounts or stale_accounts)
    if total == 0:
        summary = "No accounts saved yet."
    elif needs_attention:
        summary = "Some saved accounts need attention."
    else:
        summary = "All accounts look good."

    return {
        "total": total,
        "weak": len(weak_accounts),
        "strong": len(strong_accounts),
        "reused": len(reused_accounts),
        "reused_accounts": reused_accounts,
        "weak_accounts": weak_accounts,
        "stale": len(stale_accounts),
        "stale_accounts": stale_accounts,
        "by_category": by_category,
        "needs_attention": needs_attention,
        "summary": summary,
    }


def format_security_report(report: dict) -> str:
    """Format a security report dict as a printable string."""
    lines = [
        "=" * 40,
        "        VAULT SECURITY REPORT",
        "=" * 40,
        "",
        f"Total accounts:       {report['total']:>3}",
        f"Weak passwords:       {report['weak']:>3}",
        f"Strong passwords:     {report['strong']:>3}",
        f"Reused passwords:     {report['reused']:>3}",
        f"Stale passwords:      {report['stale']:>3}",
        "",
    ]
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


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def clear_screen() -> None:
    """Clear the terminal screen."""
    os.system("cls" if os.name == "nt" else "clear")


def print_header(title: str) -> None:
    """Print a centered header with a border."""
    print()
    print("=" * 40)
    print(f"{title:^40}")
    print("=" * 40)
    print()


def prompt_menu_choice(prompt: str = "Choose an option: ") -> str:
    """Prompt for a menu choice; exit cleanly on Ctrl-C / EOF."""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nExiting.")
        raise SystemExit(0)


def pre_unlock_menu() -> str:
    """Show the pre-unlock menu. Returns the user's choice."""
    print_header("VAULT PASSWORD MANAGER")
    print("1. Create a new vault")
    print("2. Unlock existing vault")
    print("3. Exit")
    print()
    return prompt_menu_choice()


def vault_menu() -> str:
    """Show the vault menu. Returns the user's choice."""
    print_header("VAULT MENU")
    print("1. Add new account")
    print("2. View saved accounts")
    print("3. Search for an account")
    print("4. Generate password")
    print("5. Check password strength")
    print("6. Update account")
    print("7. Delete account")
    print("8. Password security report")
    print("9. Lock vault")
    print("10. Exit")
    print()
    return prompt_menu_choice()


def create_new_vault() -> tuple[PasswordManager, str] | None:
    """Guide the user through creating a new vault."""
    print("\nCreating a new vault.")
    print("You will set a master password. It cannot be recovered if lost.")
    try:
        master_password = prompt_master_password(confirm=True)
    except ValueError as e:
        print(f"Error: {e}")
        return None
    manager = PasswordManager()
    save_encrypted_vault(manager, master_password)
    print("Vault created successfully.")
    return manager, master_password


def unlock_existing_vault() -> tuple[PasswordManager, str] | None:
    """Guide the user through unlocking an existing vault."""
    print("\nUnlocking vault.")
    try:
        master_password = prompt_master_password(confirm=False)
    except ValueError as e:
        print(f"Error: {e}")
        return None
    try:
        manager = load_encrypted_vault(master_password)
    except FileNotFoundError:
        print("No vault file found. Create a new vault first.")
        return None
    except ValueError as e:
        print(f"Error: {e}")
        return None
    print("Vault unlocked.")
    return manager, master_password


def handle_add_account(manager: PasswordManager) -> None:
    """Prompt for and add a new credential."""
    website = input("Website (e.g. github.com): ").strip()
    username = input("Username / email: ").strip()
    password = getpass.getpass("Password: ")
    category = input("Category [General]: ").strip() or "General"
    try:
        cred = manager.add(website, username, password, category)
        print(f"Added: {cred.website} / {cred.username}")
    except ValueError as e:
        print(f"Error: {e}")


def handle_view_accounts(manager: PasswordManager) -> None:
    """Display all saved accounts (without passwords)."""
    safe = manager.list_safe()
    if not safe:
        print("No accounts saved yet.")
        return
    print()
    print(f"{'Website':<25} {'Username':<25} {'Category':<15}")
    print("-" * 65)
    for item in safe:
        print(
            f"{item['website']:<25} {item['username']:<25} "
            f"{item['category']:<15}"
        )
    print()


def handle_search_account(manager: PasswordManager) -> None:
    """Search for an account by website and/or username."""
    website = input("Website (leave blank for any): ").strip() or None
    username = input("Username (leave blank for any): ").strip() or None
    if website is None and username is None:
        print("Enter at least one search term.")
        return
    cred = manager.find(website, username)
    if cred is None:
        print("No matching account found.")
        return
    print(f"\nFound: {cred.website} / {cred.username}")
    print(f"Category: {cred.category}")
    print(f"Created:  {cred.created}")
    print(f"Updated:  {cred.updated}")
    reveal = input("Reveal password? (y/N): ").strip().lower()
    if reveal == "y":
        pw = manager.reveal(website, username)
        if pw:
            print(f"Password: {pw}")


def handle_generate_password() -> None:
    """Interactive password generator."""
    try:
        length = int(input("Password length [16]: ").strip() or "16")
    except ValueError:
        print("Invalid length.")
        return

    def ask(question: str, default: bool = True) -> bool:
        ans = input(f"{question} [{'Y' if default else 'N'}]: ").strip().lower()
        if ans == "":
            return default
        return ans.startswith("y")

    use_upper = ask("Include uppercase?")
    use_lower = ask("Include lowercase?")
    use_digits = ask("Include digits?")
    use_symbols = ask("Include symbols?")
    try:
        pw = generate_password(length, use_upper, use_lower, use_digits, use_symbols)
        print(f"\nGenerated password: {pw}")
    except ValueError as e:
        print(f"Error: {e}")


def handle_check_strength() -> None:
    """Interactive password strength checker."""
    password = getpass.getpass("Enter a password to check: ")
    result = check_password_strength(password)
    print(f"\nStrength: {result['label']} (score {result['score']}/7)")
    for key, passed in result["details"].items():
        mark = "✓" if passed else "✗"
        print(f"  {mark} {key}")
    if result["advice"]:
        print("\nAdvice:")
        for tip in result["advice"]:
            print(f"  - {tip}")


def handle_update_account(manager: PasswordManager) -> None:
    """Prompt for and update an existing credential."""
    website = input("Website of account to update: ").strip()
    username = input("Username of account to update: ").strip()
    cred = manager.find(website, username)
    if cred is None:
        print("No such account.")
        return
    print("Leave blank to keep current value.")
    new_username = input(f"New username [{cred.username}]: ").strip()
    new_password = getpass.getpass("New password (blank to keep): ")
    new_category = input(f"New category [{cred.category}]: ").strip()
    try:
        manager.update(
            website,
            username,
            new_username=new_username if new_username else None,
            new_password=new_password if new_password else None,
            new_category=new_category if new_category else None,
        )
        print("Account updated.")
    except ValueError as e:
        print(f"Error: {e}")


def handle_delete_account(manager: PasswordManager) -> None:
    """Prompt for and delete an account."""
    website = input("Website of account to delete: ").strip()
    username = input("Username of account to delete: ").strip()
    confirm = input(
        f"Really delete {website} / {username}? (y/N): "
    ).strip().lower()
    if confirm != "y":
        print("Cancelled.")
        return
    if manager.delete(website, username):
        print("Account deleted.")
    else:
        print("No such account.")


def handle_security_report(manager: PasswordManager) -> None:
    """Generate and display the security report."""
    report = generate_security_report(manager)
    print()
    print(format_security_report(report))


def run_vault_loop(
    manager: PasswordManager, master_password: str
) -> tuple[bool, bool]:
    """Run the vault menu loop. Returns (locked, should_exit)."""
    while True:
        choice = vault_menu()
        if choice == "1":
            handle_add_account(manager)
        elif choice == "2":
            handle_view_accounts(manager)
        elif choice == "3":
            handle_search_account(manager)
        elif choice == "4":
            handle_generate_password()
        elif choice == "5":
            handle_check_strength()
        elif choice == "6":
            handle_update_account(manager)
        elif choice == "7":
            handle_delete_account(manager)
        elif choice == "8":
            handle_security_report(manager)
        elif choice == "9":
            try:
                save_encrypted_vault(manager, master_password)
            except Exception as e:
                print(f"Warning: could not save vault: {e}")
            print("Vault locked.")
            return True, False
        elif choice == "10":
            try:
                save_encrypted_vault(manager, master_password)
            except Exception as e:
                print(f"Warning: could not save vault: {e}")
            print("Goodbye.")
            return False, True
        else:
            print("Invalid choice. Please choose 1-10.")


def main() -> None:
    """Entry point for Vault."""
    clear_screen()
    while True:
        if not vault_exists():
            choice = pre_unlock_menu()
            if choice == "1":
                result = create_new_vault()
                if result is None:
                    continue
                manager, master_password = result
            elif choice == "2":
                print("No vault exists yet. Create one first.")
                continue
            elif choice == "3":
                print("Goodbye.")
                return
            else:
                print("Invalid choice.")
                continue
        else:
            choice = pre_unlock_menu()
            if choice == "1":
                confirm = input(
                    "A vault already exists. Overwrite it? (y/N): "
                ).strip().lower()
                if confirm != "y":
                    continue
                result = create_new_vault()
                if result is None:
                    continue
                manager, master_password = result
            elif choice == "2":
                result = unlock_existing_vault()
                if result is None:
                    continue
                manager, master_password = result
            elif choice == "3":
                print("Goodbye.")
                return
            else:
                print("Invalid choice.")
                continue

        while True:
            locked, should_exit = run_vault_loop(manager, master_password)
            if should_exit:
                return
            if locked:
                break


# ---------------------------------------------------------------------------
# Entry point — MUST be at the very bottom so all definitions run first
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()
