
import json
from pathlib import Path
from getpass import getpass
from authentication import verify_password, verify_otp

credentials = json.loads(
    Path("credentials.json").read_text()
)

salt = bytes.fromhex(credentials["salt"])
stored_hash = bytes.fromhex(credentials["password_hash"])
totp_secret = credentials["totp_secret"]

print("=== MFA Diagnostic Test ===")

password = getpass("Enter password: ")
otp = getpass("Enter six-digit OTP: ").strip()

password_valid = verify_password(
    password, salt, stored_hash
)

otp_valid = verify_otp(totp_secret, otp)

print("\n=== Diagnostic Results ===")

print("Password:", "PASS" if password_valid else "FAIL")
print("OTP:", "PASS" if otp_valid else "FAIL")

if password_valid and otp_valid:
    print("[GRANTED] Access authorized.")
else:
    print("[DENIED] Access rejected.")
