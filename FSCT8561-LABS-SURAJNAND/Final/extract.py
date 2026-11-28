
from PIL import Image
from pathlib import Path
import hashlib
import stepic

IMAGE_PATH = "evidence.png"
OUTPUT_PATH = "architect_manifesto.txt"
SIGNATURE = "The Architect"


def calculate_hash(file_path):
    return hashlib.sha256(
        Path(file_path).read_bytes()
    ).hexdigest()


def extract_manifesto():

    original_hash = calculate_hash(IMAGE_PATH)

    print("=== Digital Evidence Analysis ===")

    with Image.open(IMAGE_PATH) as img:
        print("File:", IMAGE_PATH)
        print("Format:", img.format)
        print("Dimensions:", img.size)
        print("Colour mode:", img.mode)
        print("SHA-256:", original_hash)

        print("\n=== Stepic Steganography Extraction ===")

        try:
            message = stepic.decode(img)

            if isinstance(message, bytes):
                message = message.decode("utf-8")

        except Exception as error:
            print("[FAIL] Extraction failed:", error)
            return False

    # Verify the manifesto signature
    position = message.find(SIGNATURE)

    if position == -1:
        print("[FAIL] Valid manifesto not detected.")
        return False

    # Extract the message up to the signature
    manifesto = message[:position + len(SIGNATURE)]

    print("[PASS] Manifesto signature detected.")

    # Verify original image integrity
    final_hash = calculate_hash(IMAGE_PATH)

    print("\n=== Evidence Integrity Verification ===")
    print("Original SHA-256:", original_hash)
    print("Final SHA-256:   ", final_hash)

    if original_hash != final_hash:
        print("[FAIL] Original evidence was modified.")
        return False

    print("[PASS] Original evidence remains unchanged.")

    # Save recovered manifesto
    Path(OUTPUT_PATH).write_bytes(
        manifesto.encode("utf-8")
    )

    print("\n=== Recovered Manifesto ===")
    print(manifesto)

    print("\n=== Extraction Summary ===")
    print("[PASS] Manifesto successfully recovered.")
    print("Saved to:", OUTPUT_PATH)
    print("Manifesto SHA-256:", calculate_hash(OUTPUT_PATH))

    return True


if __name__ == "__main__":
    extract_manifesto()
