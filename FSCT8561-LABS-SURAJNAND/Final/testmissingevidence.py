
import subprocess
import sys
import hashlib

from pathlib import Path

EVIDENCE_PATH = Path("architect_manifesto.txt")
BACKUP_PATH = Path("architect_manifesto.backup")
RECEIVED_PATH = Path("received_manifesto.txt")


def file_hash(path):

    if path.exists():
        return hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

    return None


def run_test():

    print("=== T15 - Missing Evidence File ===")

    if not EVIDENCE_PATH.exists():
        print("[FAIL] Original manifesto not found.")
        return

    if BACKUP_PATH.exists():
        print("[FAIL] Backup file already exists.")
        return

    original_hash = file_hash(EVIDENCE_PATH)
    received_hash = file_hash(RECEIVED_PATH)

    try:

        # Temporarily remove evidence from expected location
        EVIDENCE_PATH.rename(BACKUP_PATH)

        print("[TEST] Manifesto temporarily renamed.")
        print("[TEST] Simulating missing evidence file.")

        # Execute the existing client
        result = subprocess.run(
            [sys.executable, "client.py"],
            capture_output=True,
            text=True,
            timeout=10
        )

        print("\n=== Client Response ===")
        print(result.stdout)

        print("=== Security Evaluation ===")

        missing_detected = (
            "[FAIL] Recovered manifesto not found."
            in result.stdout
        )

        no_transmission = (
            "[SECURITY] Encrypted evidence transmitted."
            not in result.stdout
            and "[SUCCESS]" not in result.stdout
            and "[CONNECTED]" not in result.stdout
        )

        evidence_unchanged = (
            received_hash is not None
            and received_hash == file_hash(RECEIVED_PATH)
        )

        if missing_detected:
            print("[PASS] Missing evidence detected.")
        else:
            print("[FAIL] Missing evidence not detected.")

        if result.returncode == 0:
            print("[PASS] Client exited without crashing.")
        else:
            print("[FAIL] Client exited unexpectedly.")

        if no_transmission:
            print("[PASS] Invalid transmission prevented.")
        else:
            print("[FAIL] Unexpected transmission activity.")

        if evidence_unchanged:
            print("[PASS] Received evidence remains unchanged.")
        else:
            print("[FAIL] Received evidence integrity not confirmed.")

        test_passed = (
            missing_detected
            and result.returncode == 0
            and no_transmission
            and evidence_unchanged
        )

    except (OSError, subprocess.TimeoutExpired) as error:

        print("[ERROR]", error)
        test_passed = False

    finally:

        # Restore the original evidence file
        if BACKUP_PATH.exists():
            if not EVIDENCE_PATH.exists():
                BACKUP_PATH.rename(EVIDENCE_PATH)
                print("[PASS] Original manifesto restored.")
            else:
                print("[FAIL] Restore conflict. Backup preserved.")

    restored = (
        not BACKUP_PATH.exists()
        and original_hash == file_hash(EVIDENCE_PATH)
    )

    if restored:
        print("[PASS] Original SHA-256 hash preserved.")
    else:
        print("[FAIL] Original evidence integrity not confirmed.")

    if test_passed and restored:
        print("[PASS] T15 completed successfully.")
    else:
        print("[FAIL] T15 requires investigation.")

    print("=== T15 Test Completed ===")


if __name__ == "__main__":

    run_test()
