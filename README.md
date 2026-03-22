# encrypted_secrets

A single-file Python utility that handles the full lifecycle of encrypting and storing OAuth credentials (or any sensitive secret) into a PostgreSQL database using RSA-OAEP encryption.

---

## What it does

| Step | Action |
|------|--------|
| 1 | Generates a 2048-bit RSA key pair **or** loads an existing one |
| 2 | Encodes the private key to Base64 for safe storage as an environment variable |
| 3 | Encrypts `client_secret` with the public key using **RSA-OAEP / SHA-512** |
| 4 | Inserts the encrypted record as a JSON payload into PostgreSQL |
| 5 | Verifies the round-trip by decrypting and asserting equality |

---

## Requirements

Python 3.10+ and the following packages:

```
cffi==1.17.1
cryptography==44.0.0
psycopg2==2.9.10
pycparser==2.22
```

Install with:

```bash
pip install -r requirements.txt
```

---

## Configuration

Open `encrypted_secrets.py` and fill in the constants at the top of the file before running.

### Integration credentials

```python
CLIENT_ID        = "your_client_id"
CLIENT_SECRET    = "your_client_secret"
PLATFORM         = "STRIPE"    # payment provider: "STRIPE", "PAYPAL", "SQUARE"
INTEGRATION_TYPE = "OAUTH_2"   # auth method or ingestion source — see field reference below
```

#### `PLATFORM`
Identifies the external service the credentials belong to. Examples:

| Value | Description |
|-------|-------------|
| `STRIPE` | Stripe Connect or Stripe API |
| `PAYPAL` | PayPal OAuth integration |
| `SQUARE` | Square payment platform |

#### `INTEGRATION_TYPE`
Describes **how** the credentials authenticate or **how** they were ingested into the system. These are two independent concepts — use whichever fits your model:

| Value | Meaning |
|-------|---------|
| `OAUTH_2` | Standard OAuth 2.0 flow (client_id + client_secret) |
| `API_KEY` | Direct API key, no OAuth handshake |
| `BASIC_AUTH` | Username/password encoded credentials |
| `MANUAL` | Credentials entered by hand through a UI |
| `EXTERNAL_SCRIPT` | Injected programmatically by a script (like this one) |

You can also combine both dimensions using separate columns — see the schema section below.

### Database connection

```python
DB_NAME     = "your_db_name"
DB_USER     = "your_db_user"
DB_PASSWORD = "your_db_password"
DB_HOST     = "localhost"
DB_PORT     = "5432"

EXTERNAL_INTEGRATION_KEYS_TABLE = "your_table_name"
```

### RSA keys

**Option A — Auto-generate (first run):** leave `PRIVATE_KEY_PEM` and `PUBLIC_KEY_PEM` with only their header/footer lines. The script will generate a fresh pair, print both keys to stdout, and use them for that run. **Copy and store them** for future use.

**Option B — Use existing keys:** paste your PEM-formatted keys directly into the constants:

```python
PRIVATE_KEY_PEM = """-----BEGIN PRIVATE KEY-----
<your key content>
-----END PRIVATE KEY-----
"""

PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
<your key content>
-----END PUBLIC KEY-----
"""
```

---

## Usage

```bash
python encrypted_secrets.py
```

### Expected output

```
INFO | Using the RSA keys configured in the script.

=== Private Key (Base64 — store as environment variable) ===
<base64 string>

=== Algorithm ===
RSA-OAEP with SHA-512

INFO | client_secret encrypted successfully.
INFO | Record inserted successfully. ID: <uuid>

=== Decryption Verification ===
Original client_secret:  your_client_secret
Decrypted client_secret: your_client_secret

INFO | Verification passed: decrypted value matches the original.
```

---

## Database schema

The script expects a table with the following columns:

```sql
CREATE TABLE your_table_name (
    id                UUID         PRIMARY KEY,
    platform          VARCHAR(100) NOT NULL,   -- e.g. "STRIPE", "PAYPAL"
    integration_type  VARCHAR(100) NOT NULL,   -- e.g. "OAUTH_2", "API_KEY", "MANUAL"
    integration_value TEXT         NOT NULL    -- JSON string with encrypted credentials
);
```

The `integration_value` column holds a JSON object like:

```json
{
  "client_id": "your_client_id",
  "client_secret": "<base64-encoded RSA-encrypted bytes>"
}
```

### Example record

| id | platform | integration_type | integration_value |
|----|----------|-----------------|-------------------|
| `550e8400-...` | `STRIPE` | `OAUTH_2` | `{"client_id": "ca_abc123", "client_secret": "aGdF3kP9...=="}` |
| `661f9200-...` | `PAYPAL` | `EXTERNAL_SCRIPT` | `{"client_id": "AaBb123", "client_secret": "xK9mP2...=="}` |

> `platform` and `integration_type` are independent columns so you can filter or index on either dimension separately — for example, fetch all `STRIPE` records, or audit every record ingested via `EXTERNAL_SCRIPT`.

---

## Security notes

- The private key is **never** stored in the database — only the encrypted ciphertext is.
- Store the private key as a Base64 environment variable (the script prints it on first run). Never commit it to version control.
- RSA-OAEP with SHA-512 is used for both the mask generation function (MGF1) and the main hash, providing strong semantic security.
- Key size is 2048 bits. Increase to 4096 in `generate_rsa_key_pair()` for higher security requirements.

---

## File structure

```
.
├── encrypted_secrets.py   # Main script (all-in-one)
└── requirements.txt       # Python dependencies
```