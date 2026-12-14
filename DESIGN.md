# Vault — Design Notes

## Purpose
Terminal-based personal password manager. Local-first, single user,
encrypted at rest. Built for the CS50P final project.

## Program flow
1. On start, check whether vault_data/vault.enc exists.
2. If not: create vault (ask for new master password twice).
3. If yes: unlock (ask master password, decrypt).
4. Show vault menu; loop until Lock or Exit.
5. Lock = clear in-memory vault, return to pre-unlock menu.
6. Exit = clean shutdown.

## Credential fields
| Field    | Example              | Required | Editable |
|----------|----------------------|----------|----------|
| website  | github.com           | yes      | yes (as identity? no) |
| username | student@example.com  | yes      | yes      |
| password | (secret)             | yes      | yes      |
| category | Development          | no       | yes      |
| created  | 2026-12-13           | auto     | no       |
| updated  | 2026-12-13           | auto     | auto     |

Identity of a credential = (website, username) pair.

## Representation
- Milestones 5–7: list of dicts (JSON-friendly).
- Milestone 6+: Credential class; PasswordManager holds list[Credential].
- Dict keys and class attribute names are identical for trivial (de)serialization.

## CLI structure
- Pre-unlock menu: create vault, unlock vault, exit.
- Vault menu: add, view, search, generate, check strength,
  update, delete, report, lock, exit.
- Lock saves and returns to pre-unlock menu.
- Exit saves and terminates.
- Invalid choices re-prompt; Ctrl-C / EOF exits cleanly.

## Edge cases
- Corrupt vault file -> controlled error, never overwrite.
- Wrong master password -> retry N times, then exit.
- Invalid menu choice -> re-prompt.
- Duplicate (website, username) -> warn, offer overwrite/cancel.
- Search miss -> message, return to menu.
- Invalid generator input -> reject with message.
- Ctrl-C during prompt -> exit cleanly.
- Save is atomic (temp file + rename) so an interrupted save
  never destroys the previous vault.

## Explicitly out of scope
GUI, web app, multi-user, cloud sync, DB server, password reset
(losing the master password means losing the vault — by design).
