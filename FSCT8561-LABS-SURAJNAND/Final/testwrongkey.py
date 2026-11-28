
import socket
import struct
import json
import hashlib

from pathlib import Path
from cryptography.fernet import Fernet
from protocol import receive_message

HOST = "127.0.0.1"
PORT = 9000

RECEIVED_PATH = Path("received_manifesto.txt")


def file_hash():

    if RECEIVED_PATH.exists():
        return hashlib.sha256(
            RECEIVED_PATH.read_bytes()
        ).hexdigest()

    return None


def run_test():

    print("=== T14 - Incorrect Encryption Key ===")

    before_hash = file_hash()

    if before_hash is None:
        print("[FAIL] Existing received evidence not found.")
        return

    # Generate an independent encryption key
    wrong_key = Fernet.generate_key()
    wrong_cipher = Fernet(wrong_key)

    print("[TEST] Incorrect Fernet key generated.")
    print("[INFO] Original encryption key remains unchanged.")

    rejected = False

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

            # Receive legitimate server challenge
            challenge = receive_message(client)["challenge"]

            # Prepare test authentication message
            message = {
                "type": "authentication",
                "challenge": challenge,
                "password": "test-password",
                "otp": "000000"
            }

            # Encrypt using the incorrect key
            payload = wrong_cipher.encrypt(
                json.dumps(message).encode("utf-8")
            )

            print("[TEST] Message encrypted with incorrect key.")

            # Send length-prefixed encrypted message
            header = struct.pack("!I", len(payload))

            client.sendall(header + payload)

            print("[TEST] Encrypted message transmitted.")

            try:

                response = receive_message(client)

                if response.get("status") == "ACCESS_DENIED":

                    print("[PASS] Server denied access.")
                    rejected = True

                else:

                    print("[FAIL] Unexpected server response.")

            except (ConnectionError, EOFError):

                print("[PASS] Server closed the connection.")
                rejected = True

            except socket.timeout:

                print("[INCONCLUSIVE] Server response timed out.")

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR]", error)

    # Verify existing evidence integrity
    after_hash = file_hash()

    print("\n=== Evidence Integrity Verification ===")

    if before_hash == after_hash:

        print("[PASS] Existing evidence remains unchanged.")

    else:

        print("[FAIL] Existing evidence was modified.")

    print("\n=== Security Evaluation ===")

    if rejected and before_hash == after_hash:

        print("[PASS] Client-side T14 checks successful.")
        print("[ACTION] Confirm decryption rejection on server.")

    else:

        print("[INCONCLUSIVE] T14 requires further investigation.")

    print("\n=== T14 Test Completed ===")


if __name__ == "__main__":

    run_test()
