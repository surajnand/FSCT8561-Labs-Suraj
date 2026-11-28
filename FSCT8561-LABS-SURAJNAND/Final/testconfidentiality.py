
from scapy.all import sniff, TCP, IP, Raw, conf, wrpcap
from pathlib import Path

HOST = "127.0.0.1"
PORT = 9000

EVIDENCE_PATH = Path("architect_manifesto.txt")
CAPTURE_PATH = "T09_Confidentiality.pcap"

print("=== T09 - Transmission Confidentiality ===")

# Load original manifesto
original = EVIDENCE_PATH.read_bytes()

print("[INFO] Original manifesto loaded.")
print("Original size:", len(original), "bytes")

# Identify loopback interface
interface = conf.loopback_name

print("Capture interface:", interface)
print(f"Target: {HOST}:{PORT}")

print("\n[INFO] Capturing traffic for 60 seconds.")
print("[ACTION] Run client.py in another terminal.")

# Capture actual localhost TCP traffic
packets = sniff(
    iface=interface,
    filter="tcp port 9000",
    timeout=60
)

# Save captured packets
wrpcap(CAPTURE_PATH, packets)

print("\n=== Capture Results ===")
print("Total packets captured:", len(packets))

# Extract TCP payloads
segments = {}

for packet in packets:

    if IP in packet and TCP in packet and Raw in packet:

        if (
            packet[IP].src == HOST
            and packet[IP].dst == HOST
            and packet[TCP].dport == PORT
        ):

            stream = packet[TCP].sport
            sequence = packet[TCP].seq

            segments.setdefault(stream, {})[sequence] = (
                bytes(packet[Raw].load)
            )

streams = []

for stream in segments.values():

    payload = b"".join(
        stream[seq] for seq in sorted(stream)
    )

    streams.append(payload)

captured_data = b"\n".join(streams)

print("Captured client payload bytes:", len(captured_data))

if not captured_data:

    print("[FAIL] No client payload captured.")
    print("[INCONCLUSIVE] Repeat the test.")

else:

    print("\n=== Captured Payload Preview ===")
    print(repr(captured_data[:500]))

    print("\n=== Confidentiality Verification ===")

    # Search for complete manifesto and known phrases
    indicators = [
        original,
        b"The vault is not locked by a key",
        b"The Architect",
        b"Privacy is not the ability to hide"
    ]

    plaintext_found = any(
        indicator in captured_data
        for indicator in indicators
    )

    if plaintext_found:

        print("[FAIL] Manifesto plaintext detected.")
        print("[FAIL] T09 unsuccessful.")

    elif b"gAAAA" not in captured_data:

        print("[INCONCLUSIVE] Fernet token not identified.")

    else:

        print("[PASS] Fernet encrypted traffic detected.")
        print("[PASS] Manifesto plaintext not detected.")
        print("[PASS] T09 confidentiality check successful.")

print("\nCapture saved to:", CAPTURE_PATH)
print("=== Capture Completed ===")

