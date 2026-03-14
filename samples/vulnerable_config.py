# samples/vulnerable_config.py
# -----------------------------------------------------------------------
# WARNING: This file is intentionally vulnerable for DEMO purposes only.
# DO NOT use this in production code.
# -----------------------------------------------------------------------

import os
import sqlite3
import subprocess
import pickle

# ── [1] Hardcoded Secrets ───────────────────────────────────────────────
DB_HOST = "db.internal.example.com"
DB_PORT = 5432

# Hardcoded password — should be in an env var
password = "SuperSecret123!"

# Hardcoded API key — should be in a secrets manager
api_key = "AIzaSyD-9tSrke72I7mpuQlxCurrnq0Y1EXAMPLE"

# Hardcoded token — should be rotated and stored securely
auth_token = "eyJhbGciOiJIUzI1EXAMPLE.payload.signature"

# Hardcoded AWS secret
aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


# ── [2] SQL Injection Risks ──────────────────────────────────────────────
def get_user(user_id: str) -> list:
    """Fetch a user — vulnerable to SQL injection."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # BAD: direct string concatenation
    query = "SELECT * FROM users WHERE id=" + user_id
    cursor.execute(query)

    # BAD: f-string interpolation
    name_query = f"SELECT * FROM accounts WHERE username='{user_id}'"
    cursor.execute(name_query)

    return cursor.fetchall()


def delete_record(record_id: str) -> None:
    """Delete a record — vulnerable to SQL injection."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # BAD: .format() interpolation
    sql = "DELETE FROM records WHERE id={}".format(record_id)
    cursor.execute(sql)
    conn.commit()


# ── [3] Dangerous Functions ──────────────────────────────────────────────
def run_user_code(user_input: str) -> None:
    """Execute user-supplied code — EXTREMELY dangerous."""
    # BAD: eval with untrusted input
    result = eval(user_input)
    print(result)


def execute_script(script: str) -> None:
    """Execute arbitrary script strings."""
    # BAD: exec with untrusted input
    exec(script)


def run_system_command(cmd: str) -> None:
    """Run an OS command — open to command injection."""
    # BAD: os.system with user data
    os.system(cmd)

    # BAD: subprocess with shell=True
    subprocess.run(cmd, shell=True)


def load_data(raw_bytes: bytes) -> object:
    """Deserialise data — vulnerable to pickle exploit."""
    # BAD: pickle.loads from untrusted source
    return pickle.loads(raw_bytes)
