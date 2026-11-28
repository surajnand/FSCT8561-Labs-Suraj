
import hashlib
from pathlib import Path
from cryptography.fernet import InvalidToken

from encryption import (
    encrypt_evidence,
    decrypt_evidence
)

EVIDENCE_PATH = Path("architect_manifesto.txt")

print("=== Cryptographic Security Tests ===")

# Load original recovered evidence
original_data = EVIDENCE_PATH.read_bytes()

original_hash = hashlib.sha256(
    original_data
).hexdigest()

# Test 1 - Encryption
print("\n=== Test 1: Evidence Encryption ===")

encrypted_data = encrypt_evidence(original_data)

Path("encrypted_manifesto.bin").write_bytes(
    encrypted_data
)

print("Original size:", len(original_data), "bytes")
print("Encrypted size:", len(encrypted_data), "bytes")

if original_data not in encrypted_data:
    print("[PASS] Plaintext not present in encrypted payload.")
else:
    print("[FAIL] Plaintext detected.")


# Test 2 - Decryption
print("\n=== Test 2: Evidence Decryption ===")

decrypted_data = decrypt_evidence(encrypted_data)

if original_data == decrypted_data:
    print("[PASS] Evidence successfully decrypted.")
else:
    print("[FAIL] Decrypted evidence does not match.")


# Test 3 - SHA-256 integrity verification
print("\n=== Test 3: SHA-256 Integrity ===")

decrypted_hash = hashlib.sha256(
    decrypted_data
).hexdigest()

print("Original SHA-256:", original_hash)
print("Decrypted SHA-256:", decrypted_hash)

if original_hash == decrypted_hash:
    print("[PASS] Evidence integrity verified.")
else:
    print("[FAIL] Evidence integrity compromised.")


# Test 4 - Tampered payload
print("\n=== Test 4: Tamper Detection ===")

tampered_data = bytearray(encrypted_data)

position = len(tampered_data) // 2

tampered_data[position] = (
    ord("A") if tampered_data[position] != ord("A")
    else ord("B")
)

try:

    decrypt_evidence(bytes(tampered_data))

    print("[FAIL] Tampered evidence was accepted.")

except InvalidToken:

    print("[PASS] Tampered evidence rejected.")


print("\n=== Cryptographic Tests Completed ===")
