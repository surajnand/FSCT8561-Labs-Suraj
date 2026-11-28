
import socket
import hashlib
import base64

from pathlib import Path
from getpass import getpass
from cryptography.fernet import InvalidToken
from protocol import send_message, receive_message
from discovery import discover_server

EVIDENCE_PATH = Path("architect_manifesto.txt")
RECEIVED_PATH = Path("received_manifesto.txt")


# Independently verify both evidence files
def verify_file_integrity():

    print("\n=== Independent File Integrity Verification ===")

    if not EVIDENCE_PATH.exists() or not RECEIVED_PATH.exists():

        print("[FAIL] Required evidence file missing.")
        return False

    original_hash = hashlib.sha256(
        EVIDENCE_PATH.read_bytes()
    ).hexdigest()

    received_hash = hashlib.sha256(
        RECEIVED_PATH.read_bytes()
    ).hexdigest()

    print("Original SHA-256:", original_hash)
    print("Received SHA-256:", received_hash)

    if original_hash == received_hash:

        print("[PASS] Both file hashes match.")
        print("[PASS] Evidence integrity preserved.")
        return True

    print("[FAIL] File hashes do not match.")
    return False


# Start evidence transmission client
def start_client():

    print("=== Secure Evidence Transmission Client ===")

    # Check that recovered evidence exists
    if not EVIDENCE_PATH.exists():

        print("[FAIL] Recovered manifesto not found.")
        return

    # Automatically discover the evidence server
    endpoint = discover_server()

    if endpoint is None:

        print("[FAIL] Evidence server unavailable.")
        print("[BLOCKED] Evidence was not transmitted.")
        return

    host, port = endpoint

    print("\n=== Connection Configuration ===")
    print(f"Target server: {host}:{port}")
    print("[PASS] Connection configured using discovery results.")

    # Load evidence and calculate SHA-256
    evidence = EVIDENCE_PATH.read_bytes()

    evidence_hash = hashlib.sha256(
        evidence
    ).hexdigest()

    # Collect authentication credentials
    password = getpass("Enter password: ")
    otp = getpass("Enter six-digit OTP: ").strip()

    # Validate OTP format
    if len(otp) != 6 or not otp.isascii() or not otp.isdigit():

        print("[FAIL] Invalid OTP format.")
        return

    try:

        with socket.create_connection(
            (host, port), timeout=10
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

            service = banner.decode("utf-8")

            print(f"Service: {service}")

            # Verify expected service
            if service != "Evidence Server v1.0":

                print("[FAIL] Unexpected server.")
                return

            # Receive encrypted session challenge
            challenge_message = receive_message(client)

            if challenge_message.get("type") != "challenge":

                print("[FAIL] Invalid server challenge.")
                return

            challenge = challenge_message["challenge"]

            # Send encrypted authentication credentials
            send_message(client, {
                "type": "authentication",
                "challenge": challenge,
                "password": password,
                "otp": otp
            })

            print("[SECURITY] Encrypted authentication sent.")

            response = receive_message(client)

            # Verify authentication result
            if response.get("status") != "ACCESS_GRANTED":

                print("[DENIED] Authentication failed.")
                print("[BLOCKED] Evidence was not transmitted.")
                return

            print("[PASS] MFA authentication successful.")
            print("[GRANTED] Access authorized.")

            # Prepare evidence for encrypted transmission
            encoded_evidence = base64.b64encode(
                evidence
            ).decode("ascii")

            print("\n=== Secure Evidence Delivery ===")
            print("File:", EVIDENCE_PATH.name)
            print("Original size:", len(evidence), "bytes")
            print("SHA-256:", evidence_hash)

            # Send encrypted evidence
            send_message(client, {
                "type": "evidence",
                "challenge": challenge,
                "data": encoded_evidence,
                "sha256": evidence_hash
            })

            print("[SECURITY] Encrypted evidence transmitted.")

            # Receive server confirmation
            response = receive_message(client)

            if (
                response.get("status") == "TRANSFER_SUCCESS"
                and response.get("sha256") == evidence_hash
            ):

                print("[PASS] Server confirmed evidence receipt.")
                print("[PASS] SHA-256 integrity verified.")

                # Automatically compare both saved files
                if verify_file_integrity():

                    print(
                        "[SUCCESS] Secure evidence delivery completed."
                    )

                else:

                    print(
                        "[FAIL] Final integrity verification unsuccessful."
                    )

            else:

                print("[FAIL] Evidence delivery unsuccessful.")

    except InvalidToken:

        print("[DENIED] Invalid or tampered encrypted message.")

    except ConnectionRefusedError:

        print("[FAIL] Server is unavailable.")

    except socket.timeout:

        print("[FAIL] Connection timed out.")

    except ConnectionError:

        print("[FAIL] Connection interrupted.")

    except (OSError, ValueError, KeyError,
            TypeError, AttributeError):

        print("[FAIL] Communication or protocol error.")


if __name__ == "__main__":

    start_client()
