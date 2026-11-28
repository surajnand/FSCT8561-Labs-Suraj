
import pyotp
import time
import secrets

from authentication import (
    generate_salt,
    hash_password,
    generate_totp_secret,
    authenticate
)

# Generate temporary test credentials
password = secrets.token_urlsafe(16)
salt = generate_salt()
stored_hash = hash_password(password, salt)
totp_secret = generate_totp_secret()

totp = pyotp.TOTP(totp_secret, interval=30)

print("=== Authentication Security Tests ===")


def show_result(test_id, description, actual, expected):

    print(f"\n{test_id} - {description}")
    print("Expected:", "Granted" if expected else "Denied")
    print("Actual:", "Granted" if actual else "Denied")

    if actual == expected:
        print("[PASS] Test successful.")
    else:
        print("[FAIL] Test unsuccessful.")


# T05 - Correct password and valid OTP
result = authenticate(
    password,
    totp.now(),
    salt,
    stored_hash,
    totp_secret
)

show_result(
    "T05",
    "Correct password and valid OTP",
    result,
    True
)


# T06 - Incorrect password and valid OTP
result = authenticate(
    password + "incorrect",
    totp.now(),
    salt,
    stored_hash,
    totp_secret
)

show_result(
    "T06",
    "Incorrect password and valid OTP",
    result,
    False
)


# T07 - Correct password and expired OTP
expired_otp = totp.at(int(time.time()) - 60)

result = authenticate(
    password,
    expired_otp,
    salt,
    stored_hash,
    totp_secret
)

show_result(
    "T07",
    "Correct password and expired OTP",
    result,
    False
)

print("\n=== Authentication Tests Completed ===")
