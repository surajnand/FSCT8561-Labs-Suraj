
import socket
import hashlib
import struct

from pathlib import Path
from getpass import getpass
from protocol import send_message, receive_message

HOST = "127.0.0.1"
PORT = 9000

RECEIVED_PATH = Path("received_manifesto.txt")


def file_hash():

    if RECEIVED_PATH.exists():
        return hashlib.sha256(
            RECEIVED_PATH.read_bytes()
        ).hexdigest()

    return None


print("=== T11 - Interrupted Connection ===")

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

        # Authenticate with MFA
        send_message(client, {
            "type": "authentication",
            "challenge": challenge,
            "password": password,
            "otp": otp
        })

        response = receive_message(client)

        if response.get("status") != "ACCESS_GRANTED":

            print("[FAIL] Authentication unsuccessful.")
            raise SystemExit

        print("[PASS] MFA authentication successful.")

        # Announce a 500-byte message
        header = struct.pack("!I", 500)

        # Send only a partial payload
        client.sendall(header + b"Partial test payload")

        print("[TEST] Partial payload transmitted.")
        print("[TEST] Intentionally disconnecting client.")

    print("[INFO] Client connection closed.")

    # Verify that the server remains available
    with socket.create_connection(
        (HOST, PORT), timeout=10
    ) as connection:

        print("[PASS] Server remains reachable.")

    # Verify existing evidence integrity
    after_hash = file_hash()

    if before_hash is not None and before_hash == after_hash:

        print("[PASS] Existing evidence remains unchanged.")
        print("[PASS] Client-side T11 checks successful.")
        print("[ACTION] Confirm interruption in server log.")

    else:

        print("[FAIL] Evidence integrity not confirmed.")

except (OSError, ValueError, KeyError) as error:

    print("[ERROR]", error)

print("=== Test Completed ===")
