
import socket
from pathlib import Path

HOST = "127.0.0.1"

PORTS = [21, 22, 80, 443, 8000, 8080, 9000, 9999]

EXPECTED_SERVICE = "Evidence Server v1.0"


# Read only the service banner
def receive_banner(connection):

    banner = bytearray()

    while len(banner) < 1024:

        byte = connection.recv(1)

        if not byte or byte == b"\n":
            break

        banner.extend(byte)

    return banner.decode("utf-8").strip()


# Discover the evidence server
def discover_server():

    results = []
    discovered_server = None

    # Display and record discovery results
    def log(message):

        print(message)
        results.append(message)

    log("=== Network Discovery ===")
    log(f"Target: {HOST}")

    # Scan designated ports
    for port in PORTS:

        try:

            with socket.create_connection(
                (HOST, port), timeout=2
            ) as connection:

                log(f"[OPEN] Port {port}")

                try:

                    service = receive_banner(connection)

                    if service == EXPECTED_SERVICE:

                        log(f"Service: {service}")

                        discovered_server = (HOST, port)

                    else:

                        log("[INFO] Not the required evidence service.")

                except (OSError, UnicodeError):

                    log("[INFO] Service could not be identified.")

        except OSError:

            log(f"[UNAVAILABLE] Port {port}")

    # Verify connection readiness
    log("\n=== Connection Readiness ===")

    if discovered_server is not None:

        log("[PASS] Required evidence server is available.")

        log(
            f"Discovered endpoint: "
            f"{discovered_server[0]}:{discovered_server[1]}"
        )

    else:

        log("[FAIL] Required evidence server is unavailable.")

    # Save discovery results
    Path("discovery.log").write_text(
        "\n".join(results),
        encoding="utf-8"
    )

    print("Results saved to discovery.log")

    return discovered_server


# Only execute discovery when run directly
if __name__ == "__main__":

    discover_server()
