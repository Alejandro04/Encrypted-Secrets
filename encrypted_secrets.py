"""
encrypted_secrets.py
--------------------
Unified tool to:
  1. Generate an RSA key pair (public/private)
  2. Encode the private key in Base64 (for environment variables)
  3. Encrypt a client_secret with the public key (RSA-OAEP / SHA-512)
  4. Insert the encrypted record into PostgreSQL
  5. Verify decryption with the private key
"""

import uuid
import json
import base64
import logging
import psycopg2

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# ① CONFIGURATION — fill in these values before running
# ---------------------------------------------------------------------------

# Integration credentials
CLIENT_ID = ""
CLIENT_SECRET = ""
PLATFORM = ""           # payment provider — e.g. "STRIPE", "PAYPAL", "SQUARE"
INTEGRATION_TYPE = ""   # auth method or ingestion source — e.g. "OAUTH_2", "API_KEY", "MANUAL", "EXTERNAL_SCRIPT"

# PostgreSQL database connection
DB_NAME = ""
DB_USER = ""
DB_PASSWORD = ""
DB_HOST = ""
DB_PORT = ""

# Target table
EXTERNAL_INTEGRATION_KEYS_TABLE = "your_table_name"

# RSA keys — leave empty to auto-generate a new pair, or paste your existing ones
PRIVATE_KEY_PEM = """-----BEGIN PRIVATE KEY-----
-----END PRIVATE KEY-----
"""

PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
-----END PUBLIC KEY-----
"""

# ---------------------------------------------------------------------------
# ② RSA KEY PAIR GENERATION (used automatically when no keys are configured)
# ---------------------------------------------------------------------------

def generate_rsa_key_pair() -> tuple[str, str]:
    """Generate a 2048-bit RSA key pair and return (private_pem, public_pem)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    return private_pem, public_pem


# ---------------------------------------------------------------------------
# ③ PRIVATE KEY BASE64 ENCODING
# ---------------------------------------------------------------------------

def encode_private_key_to_base64(private_pem: str) -> str:
    """Return the PEM private key encoded in Base64 (useful for env vars)."""
    encoded = base64.b64encode(private_pem.encode("utf-8")).decode("utf-8")
    return encoded


# ---------------------------------------------------------------------------
# ④ RSA-OAEP SHA-512 ENCRYPTION / DECRYPTION
# ---------------------------------------------------------------------------

def load_keys(private_pem: str, public_pem: str):
    """Load PEM keys and return the cryptographic key objects."""
    private_key = serialization.load_pem_private_key(
        private_pem.encode(), password=None
    )
    public_key = serialization.load_pem_public_key(public_pem.encode())
    return private_key, public_key


def encrypt(public_key, plaintext: str) -> bytes:
    """Encrypt a string using RSA-OAEP with SHA-512."""
    return public_key.encrypt(
        plaintext.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA512()),
            algorithm=hashes.SHA512(),
            label=None,
        ),
    )


def decrypt(private_key, ciphertext: bytes) -> str:
    """Decrypt bytes using RSA-OAEP with SHA-512."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA512()),
            algorithm=hashes.SHA512(),
            label=None,
        ),
    ).decode("utf-8")


# ---------------------------------------------------------------------------
# ⑤ POSTGRESQL INSERT
# ---------------------------------------------------------------------------

def insert_external_integration_data(
    encrypted_client_secret: bytes,
    client_id: str,
    platform: str,
    integration_type: str,
) -> None:
    """Insert the encrypted integration record into the external integrations table."""
    record_id = str(uuid.uuid4())

    # Build the JSON payload storing client_id and the Base64-encoded encrypted secret
    integration_value = json.dumps(
        {
            "client_id": client_id,
            "client_secret": base64.b64encode(encrypted_client_secret).decode("utf-8"),
        }
    )

    conn = psycopg2.connect(
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
        host=DB_HOST,
        port=DB_PORT,
    )
    try:
        cursor = conn.cursor()
        insert_query = f"""
            INSERT INTO {EXTERNAL_INTEGRATION_KEYS_TABLE}
                (id, platform, integration_type, integration_value)
            VALUES (%s, %s, %s, %s);
        """
        cursor.execute(
            insert_query,
            (record_id, platform, integration_type, integration_value),
        )
        conn.commit()
        logger.info("Record inserted successfully. ID: %s", record_id)
    finally:
        cursor.close()
        conn.close()


# ---------------------------------------------------------------------------
# ⑥ MAIN FLOW
# ---------------------------------------------------------------------------

def main():
    global PRIVATE_KEY_PEM, PUBLIC_KEY_PEM

    # — Step 1: resolve RSA keys —
    # Check whether valid key content was provided (more than just the header/footer lines)
    keys_provided = (
        "BEGIN PRIVATE KEY" in PRIVATE_KEY_PEM
        and len(PRIVATE_KEY_PEM.strip().splitlines()) > 2
    )

    if not keys_provided:
        # No keys configured — generate a fresh pair and print them for storage
        logger.info("No keys found. Generating a new RSA key pair...")
        PRIVATE_KEY_PEM, PUBLIC_KEY_PEM = generate_rsa_key_pair()
        print("\n=== Public Key ===")
        print(PUBLIC_KEY_PEM)
        print("=== Private Key ===")
        print(PRIVATE_KEY_PEM)
    else:
        logger.info("Using the RSA keys configured in the script.")

    # — Step 2: encode private key to Base64 for safe storage in env vars —
    b64_private_key = encode_private_key_to_base64(PRIVATE_KEY_PEM)
    print("\n=== Private Key (Base64 — store as environment variable) ===")
    print(b64_private_key)

    # — Step 3: load key objects and encrypt the client_secret —
    private_key, public_key = load_keys(PRIVATE_KEY_PEM, PUBLIC_KEY_PEM)

    print("\n=== Algorithm ===")
    print("RSA-OAEP with SHA-512")

    encrypted_secret = encrypt(public_key, CLIENT_SECRET)
    logger.info("client_secret encrypted successfully.")

    # — Step 4: persist the encrypted record to the database —
    insert_external_integration_data(
        encrypted_client_secret=encrypted_secret,
        client_id=CLIENT_ID,
        platform=PLATFORM,
        integration_type=INTEGRATION_TYPE,
    )

    # — Step 5: verify that decryption round-trips correctly —
    print("\n=== Decryption Verification ===")
    decrypted_secret = decrypt(private_key, encrypted_secret)
    print("Original client_secret: ", CLIENT_SECRET)
    print("Decrypted client_secret:", decrypted_secret)
    assert CLIENT_SECRET == decrypted_secret, "Mismatch! Decrypted value does not match the original."
    logger.info("Verification passed: decrypted value matches the original.")


if __name__ == "__main__":
    main()