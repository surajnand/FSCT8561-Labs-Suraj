
import socket
import threading
import json
import logging
import hashlib
import base64
import secrets

from pathlib import Path
from cryptography.fernet import InvalidToken
from authentication import authenticate
from protocol import send_message, receive_message

HOST = "127.0.0.1"
PORT = 9000

stop_event = threading.Event()

RECEIVED_PATH = Path("received_manifesto.txt")

# Configure security logging
logging.basicConfig(
    filename="server.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# Load authentication credentials
credentials = json.loads(
    Path("credentials.json").read_text()
)

salt = bytes.fromhex(credentials["salt"])
stored_hash = bytes.fromhex(credentials["password_hash"])
totp_secret = credentials["totp_secret"]


# Terminal commands
def command_listener():

    while not stop_event.is_set():

        command = input().strip().lower()

        if command in ["stop", "exit", "quit"]:
            print("[INFO] Shutting down server...")
            stop_event.set()
            break

        elif command == "status":
            print(f"[RUNNING] {HOST}:{PORT}")

        else:
            print("Available commands: stop, status")


# Handle client connection
def handle_client(connection, address):

    with connection:

        connection.settimeout(10)

        try:

            print(f"[CONNECTED] {address}")
            logging.info(f"Connection from {address}")

            # Generate a unique session challenge
            challenge = secrets.token_hex(32)

            # Send service identification
            connection.sendall(
                b"Evidence Server v1.0\n"
            )

            send_message(connection, {
                "type": "challenge",
                "challenge": challenge
            })

            # Receive encrypted authentication request
            request = receive_message(connection)

            if (
                request.get("type") != "authentication"
                or request.get("challenge") != challenge
            ):

                send_message(connection, {
                    "status": "ACCESS_DENIED"
                })

                print("[DENIED] Unauthorized request.")
                logging.warning("Unauthorized request")
                return

            password = request.get("password", "")
            otp = request.get("otp", "")

            authorized = (
                isinstance(password, str)
                and isinstance(otp, str)
                and len(otp) == 6
                and otp.isascii()
                and otp.isdigit()
                and authenticate(
                    password,
                    otp,
                    salt,
                    stored_hash,
                    totp_secret
                )
            )

            if not authorized:

                send_message(connection, {
                    "status": "ACCESS_DENIED"
                })

                print("[DENIED] Authentication failed.")
                logging.warning("MFA authentication failed")
                return

            send_message(connection, {
                "status": "ACCESS_GRANTED"
            })

            print("[GRANTED] Client authenticated.")
            logging.info("MFA authentication successful")

            # Receive evidence only after authentication
            request = receive_message(connection)

            if (
                request.get("type") != "evidence"
                or request.get("challenge") != challenge
            ):
                raise ValueError("Invalid evidence request")

            evidence = base64.b64decode(
                request["data"],
                validate=True
            )

            supplied_hash = request["sha256"]

            calculated_hash = hashlib.sha256(
                evidence
            ).hexdigest()

            print("\n=== Evidence Integrity Verification ===")
            print("Received SHA-256:", supplied_hash)
            print("Calculated SHA-256:", calculated_hash)

            if supplied_hash != calculated_hash:

                send_message(connection, {
                    "status": "INTEGRITY_FAILED"
                })

                print("[FAIL] Evidence integrity compromised.")
                logging.warning("Evidence integrity failed")
                return

            # Save verified evidence
            RECEIVED_PATH.write_bytes(evidence)

            print("[PASS] Evidence integrity verified.")
            print("[PASS] Evidence successfully received.")
            print(f"Saved to: {RECEIVED_PATH}")

            logging.info(
                f"Evidence received. SHA-256: {calculated_hash}"
            )

            send_message(connection, {
                "status": "TRANSFER_SUCCESS",
                "sha256": calculated_hash
            })

        except InvalidToken:

            print("[DENIED] Tampered encrypted message.")
            logging.warning("Invalid encrypted payload")

        except (ConnectionError, socket.timeout):

            print("[INFO] Connection closed or interrupted.")
            logging.info("Connection closed or interrupted")

        except (OSError, ValueError, KeyError,
                TypeError, AttributeError):

            print("[ERROR] Invalid request or transfer failure.")
            logging.warning("Invalid request or transfer failure")


# Start server
def start_server():

    with socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as server:

        server.bind((HOST, PORT))
        server.listen()
        server.settimeout(1)

        print("=== Secure Evidence Receiving Server ===")
        print(f"[LISTENING] {HOST}:{PORT}")
        print("[SECURITY] MFA authentication enabled.")
        print("[SECURITY] Fernet encryption enabled.")
        print("[SECURITY] SHA-256 verification enabled.")
        print("Type 'stop' to shut down the server.")
        print("Type 'status' to check server status.")

        logging.info("Secure server started")

        threading.Thread(
            target=command_listener,
            daemon=True
        ).start()

        while not stop_event.is_set():

            try:

                connection, address = server.accept()

                handle_client(connection, address)

            except socket.timeout:
                continue

    print("[STOPPED] Server successfully shut down.")
    logging.info("Server stopped")


if __name__ == "__main__":
    start_server()
