import secrets
import string
import re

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
