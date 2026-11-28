
import hashlib
import secrets
import hmac
import pyotp
import time
import threading

ITERATIONS = 600000
OTP_INTERVAL = 30

# Track the last accepted TOTP time step
used_otp_steps = {}

# Prevent simultaneous OTP reuse
otp_lock = threading.Lock()


# Generate a random salt
def generate_salt():
    return secrets.token_bytes(16)


# Generate a salted password hash
def hash_password(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )


# Verify the supplied password
def verify_password(password, salt, stored_hash):

    calculated_hash = hash_password(password, salt)

    return hmac.compare_digest(
        calculated_hash,
        stored_hash
    )


# Generate a unique TOTP secret
def generate_totp_secret():
    return pyotp.random_base32()


# Verify the one-time password
def verify_otp(secret, otp):

    totp = pyotp.TOTP(
        secret,
        interval=OTP_INTERVAL
    )

    return totp.verify(
        otp,
        valid_window=0
    )


# Verify OTP and prevent replay
def verify_otp_once(secret, otp):

    if not isinstance(otp, str):
        return False

    if len(otp) != 6 or not otp.isascii() or not otp.isdigit():
        return False

    with otp_lock:

        current_time = int(time.time())

        current_step = current_time // OTP_INTERVAL

        totp = pyotp.TOTP(
            secret,
            interval=OTP_INTERVAL
        )

        # Verify OTP authenticity and expiration
        if not totp.verify(
            otp,
            for_time=current_time,
            valid_window=0
        ):

            return False

        # Identify the account without storing its raw secret
        account_id = hashlib.sha256(
            secret.encode("utf-8")
        ).hexdigest()

        # Check whether this time step was already accepted
        last_used_step = used_otp_steps.get(
            account_id, -1
        )

        if current_step <= last_used_step:

            print("[SECURITY] OTP replay attempt rejected.")
            return False

        # Mark the current time step as consumed
        used_otp_steps[account_id] = current_step

        return True


# Require both authentication factors
def authenticate(password, otp, salt,
                 stored_hash, totp_secret):

    # Verify password before consuming the OTP
    password_valid = verify_password(
        password, salt, stored_hash
    )

    if not password_valid:
        return False

    # Verify OTP with replay protection
    otp_valid = verify_otp_once(
        totp_secret, otp
    )

    return otp_valid


if __name__ == "__main__":

    print("=== Authentication Module ===")
    print("[PASS] Authentication module loaded.")
    print("[SECURITY] Salted password hashing enabled.")
    print("[SECURITY] 30-second OTP validation enabled.")
    print("[SECURITY] OTP replay protection enabled.")
