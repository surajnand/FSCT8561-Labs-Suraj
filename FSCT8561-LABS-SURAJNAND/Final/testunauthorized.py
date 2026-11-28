
import socket
import hashlib
import base64

from pathlib import Path
from protocol import send_message, receive_message

HOST = "127.0.0.1"
PORT = 9000

print("=== T08 - Unauthorized Evidence Transfer ===")

received_path = Path("received_manifesto.txt")


def file_hash():
    if received_path.exists():
        return hashlib.sha256(
            received_path.read_bytes()
        ).hexdigest()
    return None


before_hash = file_hash()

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
        challenge_message = receive_message(client)
        challenge = challenge_message["challenge"]

        # Prepare harmless test evidence
        evidence = b"Unauthorized test evidence"

        print("[TEST] Skipping MFA authentication.")
        print("[TEST] Attempting unauthorized transfer.")

        send_message(client, {
            "type": "evidence",
            "challenge": challenge,
            "data": base64.b64encode(evidence).decode(),
            "sha256": hashlib.sha256(evidence).hexdigest()
        })

        response = receive_message(client)

        print("Server response:", response.get("status"))

        after_hash = file_hash()

        if (
            response.get("status") == "ACCESS_DENIED"
            and before_hash == after_hash
        ):
            print("[PASS] Unauthorized transfer rejected.")
            print("[PASS] Received evidence remains unchanged.")
            print("[PASS] T08 successful.")

        else:
            print("[FAIL] T08 unsuccessful.")

except (OSError, ValueError, KeyError) as error:

    print("[ERROR] Test could not be completed.")
    print(error)
