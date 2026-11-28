
import json
import struct

from encryption import (
    encrypt_evidence,
    decrypt_evidence
)

MAX_MESSAGE_SIZE = 1024 * 1024


# Receive the exact number of bytes
def receive_exact(connection, size):

    data = bytearray()

    while len(data) < size:

        packet = connection.recv(size - len(data))

        if not packet:
            raise ConnectionError(
                "Connection interrupted."
            )

        data.extend(packet)

    return bytes(data)


# Send an encrypted JSON message
def send_message(connection, message):

    plaintext = json.dumps(message).encode("utf-8")

    encrypted = encrypt_evidence(plaintext)

    if len(encrypted) > MAX_MESSAGE_SIZE:
        raise ValueError("Message too large.")

    header = struct.pack("!I", len(encrypted))

    connection.sendall(header + encrypted)


# Receive and decrypt a message
def receive_message(connection):

    header = receive_exact(connection, 4)

    message_size = struct.unpack("!I", header)[0]

    if not 0 < message_size <= MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message size.")

    encrypted = receive_exact(
        connection, message_size
    )

    plaintext = decrypt_evidence(encrypted)

    return json.loads(plaintext.decode("utf-8"))


if __name__ == "__main__":

    print("=== Secure Communication Protocol ===")
    print("[PASS] Protocol module loaded.")

