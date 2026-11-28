# FSCT8561 Final Project — Secure Evidence Recovery and Transmission

## 1. Project overview

This project demonstrates digital evidence recovery and secure transmission in a controlled localhost environment. It combines network discovery, PNG steganography extraction, password authentication, time-based one-time passwords (TOTP), Fernet authenticated encryption, TCP communication and SHA-256 integrity verification.

The system recovers the Architect's manifesto from the supplied evidence image and transmits it to an authenticated evidence receiving server.

## 2. Requirements

- Windows 10 or 11 and PowerShell
- Python 3 and pip
- Npcap with loopback capture support (for T09)
- Supplied `evidence.png` and `clean_image.png` test fixtures
- Python dependencies listed in `requirements.txt`, including Pillow, stepic, pyotp, cryptography and Scapy

Wireshark is not required to execute the Python capture test. It may optionally be used to inspect the resulting PCAP.

## 3. Installation

Clone the repository or extract the submitted ZIP. Open PowerShell in the `Final` directory. All commands below assume that directory is the current working directory.

```powershell
py -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

For convenience, activate the environment:

```powershell
.\venv\Scripts\Activate.ps1
```

Use `python` for the remaining commands. If activation is blocked, replace `python` with `.\venv\Scripts\python.exe` in each command and use the same interpreter in every terminal. If dependency installation fails, review the dependency list for unrelated packages or incompatible versions before proceeding.

## 4. Generate local test credentials and keys

Run the following scripts once during initial configuration:

```powershell
python setupcredentials.py
python encryption.py
```

Enter and confirm a new test password when prompted. Do not use a real account password. The setup is intended to generate a salted password hash, a TOTP secret and the local authenticator configuration. The encryption setup generates the Fernet key.

Check that `credentials.json`, `authenticator.key` and `encryption.key` exist locally. If any are missing, inspect the setup script before proceeding. Do not copy another user's secrets or independently generate a mismatched authenticator secret.

Keep these files private. Do not commit or include them in the submitted ZIP. Generate fresh secrets for each new installation. Do not regenerate credentials or keys while the server is running.

## 5. Recover the hidden evidence

Ensure `evidence.png` is present in the project directory. If supplied only as `evidence.zip`, extract the trusted assignment archive first.

```powershell
python extract.py
```

Expected results:

- PNG metadata and original SHA-256 hash displayed.
- Stepic steganography extraction detects the manifesto signature.
- Original evidence hash remains unchanged.
- Recovered text is saved to `architect_manifesto.txt`.

The demonstrated original manifesto was 261 bytes. Its SHA-256 hash was:

```text
e69979d4371bb4417948f13893e5a1d69cde2848cdd8328881cfbe4719e3831a
```

Use this reference only for the same supplied evidence fixture.

## 6. Start the server and perform secure transmission

Open three PowerShell terminals in the Final directory, using the configured Python environment in each.

### Terminal 1 — Evidence server

```powershell
python server.py
```

The server listens on `127.0.0.1:9000` and reports that MFA, Fernet encryption and SHA-256 verification are enabled. Keep this terminal running. Enter `status` to check server status or `stop` to shut it down.

### Terminal 2 — OTP generator

```powershell
python generateotp.py
```

Use the current six-digit TOTP generated from the local authenticator configuration. The code changes every 30 seconds. Use a fresh, previously unused code for every successful authentication. If the generator exits, run it again when needed.

### Terminal 3 — Evidence client

```powershell
python client.py
```

The client checks for the recovered manifesto, scans designated localhost ports, identifies `Evidence Server v1.0`, and configures its connection using the discovery results. Enter the test password and a fresh OTP when prompted. Do not reuse an OTP accepted by another test.

Expected successful output includes:

```text
[PASS] Connection configured using discovery results.
[PASS] MFA authentication successful.
[GRANTED] Access authorized.
[SECURITY] Encrypted evidence transmitted.
[PASS] Server confirmed evidence receipt.
[PASS] SHA-256 integrity verified.
[PASS] Both file hashes match.
[PASS] Evidence integrity preserved.
[SUCCESS] Secure evidence delivery completed.
```

The server saves the recovered evidence as `received_manifesto.txt`. The client independently compares the SHA-256 hashes of the original and received files. This independent comparison assumes both processes share the local project directory.

Optional manual verification in PowerShell:

```powershell
(Get-FileHash architect_manifesto.txt -Algorithm SHA256).Hash -eq (Get-FileHash received_manifesto.txt -Algorithm SHA256).Hash
```

Expected result: `True`.

## 7. Security and functional tests

Run the tests in the controlled localhost environment only. Start the server for network tests unless the procedure explicitly requires it to be stopped. Establish a successful baseline transfer first so tests that check existing received evidence have a reference file. Use a fresh OTP for each authenticated test.

| ID | Test | Procedure | Expected result |
|---|---|---|---|
| T01 | Server availability | Start server; `python discovery.py` | Port 9000 and expected service detected |
| T02 | Server unavailability | Stop server; `python discovery.py` or `python client.py` | Server unavailable; client blocks transfer |
| T03 | Image without manifesto | Temporarily configure `extract.py` to read `clean_image.png`; run it; restore the original input setting | Valid manifesto not detected |
| T04 | Successful extraction | `python extract.py` with `evidence.png` | Manifesto recovered; source hash unchanged |
| T05 | Valid password and OTP | `python testauthentication.py` | Granted |
| T06 | Incorrect password | Same authentication test script | Denied |
| T07 | Expired OTP | Same authentication test script | Denied |
| T08 | Unauthorized transfer | `python testunauthorized.py` | ACCESS_DENIED; existing evidence unchanged |
| T09 | Transmission confidentiality | `python testconfidentiality.py` while completing a successful client transfer | Encrypted traffic detected; manifesto plaintext absent |
| T10 | Tampered encrypted payload | `python testtamper.py`; supply valid credentials | Server rejects tampered message; evidence unchanged |
| T11 | Interrupted connection | `python testinterruption.py`; supply valid credentials | Server remains reachable; evidence unchanged |
| T12 | End-to-end integration | `python client.py` with valid credentials | Successful transfer and matching hashes |
| T13 | OTP replay | `python testreplay.py`; supply valid password and fresh OTP | First attempt granted; immediate reuse denied |
| T14 | Incorrect encryption key | `python testwrongkey.py` | Server rejects encrypted message; evidence unchanged |
| T15 | Missing evidence file | `python testmissingevidence.py` | Client stops safely; original manifesto restored |

T05–T07 run together in the authentication test script. For T10, T11, T13 and T14, also inspect the server output to confirm the intended rejection or interruption. For T13, confirm the server explicitly reports replay rejection rather than OTP expiration. Restore the normal extraction input after T03 and rerun T04 before continuing.

### Additional standalone checks

Run `python verifymfa.py` to check password and OTP authentication locally. Use a fresh OTP for subsequent server authentication.

```powershell
python testencryption.py
```

This tests encryption, decryption, SHA-256 integrity and tamper rejection.

## 8. Packet capture (T09)

Install Npcap and ensure loopback capture is available. If capture permissions fail, use an appropriately authorized elevated terminal.

1. Keep the server running.
2. Start `python testconfidentiality.py` in another terminal.
3. During its 60-second capture window, run `python client.py` and complete authentication and evidence delivery using a fresh OTP.
4. Wait for the capture results and inspect `T09_Confidentiality.pcap` if needed.

The final demonstrated run captured 27 packets and 1,104 client payload bytes. Exact counts may vary. Confirm that both authentication and evidence transfer were captured; a PASS based only on authentication traffic is insufficient. The test checks for encrypted traffic and absence of manifesto plaintext in the captured payload; it is not a proof of confidentiality under all conditions.

## 9. Project file guide

| File | Purpose |
|---|---|
| `discovery.py` | Local port scanning and service identification |
| `extract.py` | Steganography extraction and original evidence integrity checks |
| `authentication.py` | Salted PBKDF2 password hashing, TOTP verification and authentication |
| `setupcredentials.py` | Initial test credential configuration |
| `generateotp.py` | Local TOTP generation |
| `verifymfa.py` | Standalone authentication verification |
| `encryption.py` | Fernet cryptographic setup and operations |
| `protocol.py` | Encrypted message framing and communication |
| `server.py` | Authentication, evidence receipt and verification |
| `client.py` | Discovery, authentication, encrypted transfer and hash comparison |
| `test*.py` | Functional and security test scripts |
| `requirements.txt` | Python dependencies |
| `evidence.png`, `clean_image.png` | Positive and negative extraction fixtures |
| `architect_manifesto.txt` | Recovered manifesto |
| `received_manifesto.txt` | Received evidence |
| `discovery.log`, `server.log` | Discovery and server activity logs |
| `T09_Confidentiality.pcap` | Captured test traffic |

## 10. Security design and limitations

- Passwords are hashed using PBKDF2-HMAC-SHA256 with a random salt and 600,000 iterations.
- TOTP uses a 30-second interval. Previously accepted OTPs are rejected during the running server session.
- Fernet provides authenticated encryption; SHA-256 comparisons verify evidence consistency.
- The system is restricted to localhost. Service banners alone do not authenticate a server.
- The local OTP generator is a demonstration of a second authentication mechanism, not an independently isolated possession factor.
- Shared local key storage is suitable only for this controlled demonstration. Production use would require protected key provisioning, stronger separation of factors, persistent replay protection and appropriate transport security.
- Replay protection may reset when the server restarts. Do not claim persistent replay prevention without verifying it.

## 11. Troubleshooting

| Issue | Action |
|---|---|
| Module not found | Install requirements using the same interpreter used to run scripts |
| Server unavailable | Start server and confirm port 9000 is listening |
| Port already in use | Stop the previous server instance; check the port with `Get-NetTCPConnection -LocalPort 9000` |
| OTP rejected | Wait for a fresh code, confirm password and matching authenticator configuration |
| Missing key or credentials | Run the initial configuration scripts; restart server after configuration |
| Missing manifesto | Run extraction with the original evidence image |
| Hash mismatch | Stop and investigate the evidence files; do not treat the transfer as verified |
| Empty or incomplete capture | Check Npcap loopback support and complete the client transfer within the capture window |

## 12. Submission and demonstration

Include the Python scripts, dependency list, README and authorized test fixtures in the codebase ZIP. Include sanitized screenshots or logs and the architecture diagram in the separate final report. Keep generated evidence and PCAP files locally for demonstration, and include them in submissions only as permitted by the instructor.

Exclude `venv/`, `__pycache__/`, `credentials.json`, `authenticator.key`, `encryption.key`, other secret files and unnecessary temporary files. Review scripts and logs for embedded secrets before publishing. A GitHub upload does not replace the required ZIP submission.

Before the live demonstration, verify installation, secret generation, extraction, server startup, successful transfer and selected negative security tests using the documented commands.
