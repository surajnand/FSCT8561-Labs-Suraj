
from cryptography.fernet import Fernet
from pathlib import Path

KEY_PATH = Path("encryption.key")


# Generate and store an encryption key
def generate_key():

    if KEY_PATH.exists():
        print("[INFO] Encryption key already exists.")
        return

    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)

    print("[PASS] Encryption key generated.")


# Load the encryption key
def load_key():

    return KEY_PATH.read_bytes()


# Encrypt evidence
def encrypt_evidence(data):

    cipher = Fernet(load_key())

    return cipher.encrypt(data)


# Decrypt and authenticate evidence
def decrypt_evidence(encrypted_data):

    cipher = Fernet(load_key())

    return cipher.decrypt(encrypted_data)


if __name__ == "__main__":

    print("=== Cryptographic Setup ===")

    generate_key()

    print("[PASS] Encryption module ready.")
