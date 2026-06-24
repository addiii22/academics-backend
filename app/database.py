import json
import os
from datetime import datetime, timezone
from pathlib import Path

import firebase_admin
from dotenv import load_dotenv
from firebase_admin import credentials, db


load_dotenv()


def initialize_firebase():
    if firebase_admin._apps:
        return

    firebase_creds = os.environ.get("FIREBASE_CREDENTIALS")
    firebase_creds_file = os.environ.get("FIREBASE_CREDENTIALS_FILE")
    database_url = os.environ.get("FIREBASE_DATABASE_URL")

    if firebase_creds:
        cred_dict = json.loads(firebase_creds)
        cred = credentials.Certificate(cred_dict)
    elif firebase_creds_file:
        cred_path = Path(firebase_creds_file).expanduser().resolve()
        if not cred_path.exists():
            raise FileNotFoundError(f"FIREBASE_CREDENTIALS_FILE not found: {cred_path}")
        cred = credentials.Certificate(str(cred_path))
    else:
        raise RuntimeError(
            "Firebase is not configured. Set FIREBASE_CREDENTIALS (JSON string) "
            "or FIREBASE_CREDENTIALS_FILE (path to service account JSON), and FIREBASE_DATABASE_URL."
        )

    if not database_url:
        raise RuntimeError("FIREBASE_DATABASE_URL is not configured.")

    firebase_admin.initialize_app(cred, {"databaseURL": database_url})


initialize_firebase()


def get_db():
    return db.reference("/")


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def log_audit_event(
    *,
    user_id: str,
    action: str,
    resource_id: str | None = None,
    metadata: dict | None = None,
):
    """
    Store auditable admin/teacher actions under /audit_logs.
    """
    entry = {
        "user_id": user_id,
        "action": action,
        "resource_id": resource_id,
        "timestamp": utcnow_iso(),
        "metadata": metadata or {},
    }
    db.reference("/audit_logs").push(entry)
