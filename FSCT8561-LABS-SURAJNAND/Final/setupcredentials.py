
import json
from pathlib import Path
from getpass import getpass

from authentication import (
    generate_salt,
    hash_password,
    generate_totp_secret
)

CONFIG_PATH = Path("credentials.json")


def setup_credentials():

    print("=== Authentication Setup ===")

    if CONFIG_PATH.exists():
        print("[!] Credentials already configured.")
        return

    password = getpass("Create a test password: ")
    confirm = getpass("Confirm password: ")

    if password != confirm:
        print("[FAIL] Passwords do not match.")
        return

    if len(password) < 12:
        print("[FAIL] Use at least 12 characters.")
        return

    salt = generate_salt()
    stored_hash = hash_password(password, salt)
    totp_secret = generate_totp_secret()

    credentials = {
        "salt": salt.hex(),
        "password_hash": stored_hash.hex(),
        "totp_secret": totp_secret
    }

    CONFIG_PATH.write_text(
        json.dumps(credentials, indent=4)
    )

    print("[PASS] Salted password hash generated.")
    print("[PASS] TOTP secret generated.")
    print("[PASS] Credentials saved locally.")
    print("[PASS] No plaintext password stored.")


if __name__ == "__main__":
    setup_credentials()
