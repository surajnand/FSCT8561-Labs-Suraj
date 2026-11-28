
import socket
import time

from getpass import getpass
from protocol import send_message, receive_message

HOST = "127.0.0.1"
PORT = 9000


def authenticate(password, otp):

    with socket.create_connection(
        (HOST, PORT), timeout=10
    ) as client:

        # Receive service banner
        banner = bytearray()

        while len(banner) < 1024:

            byte = client.recv(1)

            if not byte:
                raise ConnectionError("Connection closed.")

            if byte == b"\n":
                break

            banner.extend(byte)

        # Receive a fresh session challenge
        challenge = receive_message(client)["challenge"]

        # Submit authentication credentials
        send_message(client, {
            "type": "authentication",
            "challenge": challenge,
            "password": password,
            "otp": otp
        })

        response = receive_message(client)

        return response.get("status")


def run_test():

    print("=== T13 - OTP Replay Test ===")

    password = getpass("Enter password: ")
    otp = getpass("Enter fresh six-digit OTP: ")

    try:

        start_time = time.monotonic()

        # First authentication attempt
        print("\n=== First Authentication Attempt ===")

        first_result = authenticate(password, otp)

        print("Server response:", first_result)

        if first_result != "ACCESS_GRANTED":

            print("[INCONCLUSIVE] Initial authentication failed.")
            print("[ACTION] Repeat using a fresh valid OTP.")
            return

        print("[PASS] Initial authentication successful.")

        # Reuse the same OTP on a new connection
        print("\n=== Second Authentication Attempt ===")
        print("[TEST] Reusing the previously accepted OTP.")

        second_result = authenticate(password, otp)

        elapsed = time.monotonic() - start_time

        print("Server response:", second_result)
        print(f"Elapsed time: {elapsed:.2f} seconds")

        # Evaluate replay protection
        print("\n=== Security Evaluation ===")

        if second_result == "ACCESS_GRANTED":

            print("[FAIL] Previously used OTP accepted.")
            print("[VULNERABILITY] OTP replay is possible.")
            print("[RECOMMENDATION] Track previously accepted OTPs.")

        elif second_result == "ACCESS_DENIED":

            print("[INFO] Reused OTP rejected.")
            print("[ACTION] Confirm OTP had not expired.")
            print("[RESULT] Replay protection requires confirmation.")

        else:

            print("[INCONCLUSIVE] Unexpected server response.")

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR]", error)

    print("\n=== T13 Test Completed ===")


if __name__ == "__main__":

    run_test()
