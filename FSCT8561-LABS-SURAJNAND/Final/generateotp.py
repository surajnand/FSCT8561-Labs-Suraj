
import pyotp
import time
from pathlib import Path

CONFIG_PATH = Path("authenticator.key")


def generate_otp():

    print("=== Evidence Server Authenticator ===")

    # Check whether the authenticator key exists
    if not CONFIG_PATH.exists():
        print("[FAIL] Authenticator key not found.")
        return

    # Load the TOTP secret
    secret = CONFIG_PATH.read_text(
        encoding="utf-8-sig"
    ).strip()

    # Configure 30-second TOTP intervals
    totp = pyotp.TOTP(secret, interval=30)

    while True:

        remaining = 30 - time.time() % 30

        # Wait for a fresh OTP if time is too short
        if remaining < 25:
            print("\nWaiting for a fresh OTP...")
            time.sleep(remaining + 0.1)

        # Generate the current OTP
        otp = totp.now()
        remaining = 30 - int(time.time()) % 30

        print(f"\nOTP: {otp}")
        print(f"Expires in: {remaining} seconds")

        command = input(
            "\nPress Enter to refresh or type 'exit': "
        ).strip().lower()

        if command in ["exit", "stop", "quit"]:
            print("[STOPPED] Authenticator closed.")
            break


if __name__ == "__main__":
    generate_otp()
