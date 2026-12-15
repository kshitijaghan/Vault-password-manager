# VAULT — Personal Password Manager

#### Video Demo: https://youtu.be/U0dSX0s55WY
## Description

Vault is a terminal-based personal password manager written in Python for the CS50P final project. It lets a single user create an encrypted vault protected by a master password, then add, view, search, update and delete website credentials, generate strong random passwords, check password strength, and view a security report that flags weak, reused and stale passwords.

I built Vault because password managers are a practical, everyday tool and the problem — securely storing secrets locally — is a good fit for the Python standard library plus one well-established cryptography library. The project deliberately stays command-line only: no GUI, no web server, no cloud sync. That keeps the focus on Python and on getting the security model right rather than on UI work.

The vault is stored locally as an encrypted file at `vault_data/vault.enc`. The master password is never stored. When the user creates a vault, a random 16-byte salt is generated and a Fernet key is derived from the master password using PBKDF2-HMAC-SHA256 with 100,000 iterations. The vault data (JSON) is then encrypted with Fernet, which provides authenticated encryption: if the ciphertext is tampered with, or the wrong master password is supplied, decryption fails with a controlled error. Losing the master password means losing the vault — there is intentionally no reset feature.

## Files

- `project.py` — the main application. Contains `main()`, the CS50P-required top-level functions (`generate_password`, `check_password_strength`, `validate_credential`), the OOP layer (`Credential`, `PasswordManager`, `PasswordGenerator`), storage functions for both plaintext JSON and encrypted vaults, and the CLI handlers.
- `test_project.py` — pytest suite covering password generation, strength analysis, credential validation, the OOP layer, JSON storage, encryption/decryption, and the security report.
- `requirements.txt` — external dependencies: `cryptography` and `pytest`.
- `DESIGN.md` — design notes written before coding: program flow, credential data model, and named edge cases.
- `README.md` — this file.
- `.gitignore` — excludes `vault_data/` and other generated files so no real credentials are ever committed.

## Installation

```bash
python -m pip install -r requirements.txt
```

## Usage

```bash
python project.py
```

You will see a pre-unlock menu with three options: create a new vault, unlock an existing vault, or exit. After creating or unlocking, you get the vault menu with ten options: add, view, search, generate a password, check strength, update, delete, security report, lock, and exit. "Lock" saves the vault and returns to the pre-unlock menu; "Exit" saves and quits.

## Design Decisions

- **Credential identity = (website, username).** Two accounts on the same site differ by username. Duplicate detection, search and update/delete targets all use this pair.
- **Two APIs.** The dict-based top-level functions (`add_credential`, `search_credential`, …) are the canonical, easily-tested function API. The `PasswordManager` class reimplements the same operations over `Credential` objects and is what the CLI uses. Keeping both means the required top-level functions remain testable in isolation while the OOP layer demonstrates Week 8.
- **Salt + PBKDF2 + Fernet.** Fernet keys must be 32 bytes, URL-safe base64. PBKDF2 turns the master password into such a key using a stored salt. Salt prevents rainbow-table and precomputation attacks across users. 100,000 iterations makes brute-forcing the master password expensive.
- **Atomic writes.** Saves write to a `.tmp` file and `os.replace` it into place, so an interrupted save never destroys the previous vault.
- **No password in reports or repr.** `Credential.__repr__`, `format_security_report` and `view_credentials` deliberately omit passwords. The only places a password is shown are the generator output and the "Reveal password?" confirmation path.

## Testing

```bash
pytest -v
```

The suite covers the three required top-level functions plus the credential API, OOP layer, storage, encryption and report. Tests use pytest's `tmp_path` fixture so they never touch the real vault.
