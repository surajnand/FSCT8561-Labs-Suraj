
import socket
import hashlib
import base64
import json
import struct

from pathlib import Path
from getpass import getpass
from protocol import send_message, receive_message
from encryption import encrypt_evidence

HOST = "127.0.0.1"
PORT = 9000

RECEIVED_PATH = Path("received_manifesto.txt")


def file_hash():
    if RECEIVED_PATH.exists():
        return hashlib.sha256(
            RECEIVED_PATH.read_bytes()
        ).hexdigest()
    return None


print("=== T10 - Tampered Encrypted Payload ===")

before_hash = file_hash()

password = getpass("Enter password: ")
otp = getpass("Enter six-digit OTP: ")

try:

    with socket.create_connection(
        (HOST, PORT), timeout=10
    ) as client:

        print("[CONNECTED] Server connection established.")

        # Receive service banner
        banner = bytearray()

        while len(banner) < 1024:

            byte = client.recv(1)

            if not byte:
                raise ConnectionError("Connection closed.")

            if byte == b"\n":
                break

            banner.extend(byte)

        print("Service:", banner.decode())

        # Receive session challenge
        challenge = receive_message(client)["challenge"]

        # Complete authentication
        send_message(client, {
            "type": "authentication",
            "challenge": challenge,
            "password": password,
            "otp": otp
        })

        response = receive_message(client)

        if response.get("status") != "ACCESS_GRANTED":

            print("[FAIL] Authentication unsuccessful.")
            print("[INCONCLUSIVE] Repeat with valid credentials.")
            raise SystemExit

        print("[PASS] MFA authentication successful.")

        # Prepare harmless test evidence
        evidence = b"Tamper detection test evidence"

        message = {
            "type": "evidence",
            "challenge": challenge,
            "data": base64.b64encode(evidence).decode(),
            "sha256": hashlib.sha256(evidence).hexdigest()
        }

        # Encrypt the evidence message
        plaintext = json.dumps(message).encode("utf-8")

        encrypted = bytearray(
            encrypt_evidence(plaintext)
        )

        # Intentionally modify the encrypted payload
        position = len(encrypted) // 2

        encrypted[position] = (
            ord("A") if encrypted[position] != ord("A")
            else ord("B")
        )

        print("[TEST] Encrypted payload modified.")

        # Send tampered payload
        header = struct.pack("!I", len(encrypted))

        client.sendall(header + encrypted)

        print("[TEST] Tampered payload transmitted.")

        rejected = False

        try:

            response = receive_message(client)

            print("Server response:", response)

        except (ConnectionError, ConnectionResetError):

            rejected = True

            print("[PASS] Server closed the connection.")

        except socket.timeout:

            print("[INCONCLUSIVE] Server response timed out.")

        after_hash = file_hash()

        if rejected and before_hash == after_hash:

            print("[PASS] Existing evidence remains unchanged.")
            print("[PASS] Client-side T10 checks successful.")
            print("[ACTION] Confirm tamper rejection in server log.")

        else:

            print("[FAIL] T10 not confirmed.")

except OSError as error:

    print("[ERROR]", error)

print("=== Test Completed ===")
