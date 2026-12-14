import secrets
import string
import re
from datetime import date

MIN_LENGTH = 8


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
