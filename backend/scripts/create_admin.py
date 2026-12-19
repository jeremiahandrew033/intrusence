"""
Create the first admin user interactively.

Usage:
    python -m backend.scripts.create_admin

Prompts for username and password (min 8 chars). Does NOT print the password.
"""

import sys
import getpass
from pathlib import Path

# Ensure project root is on sys.path
project_root = str(Path(__file__).resolve().parent.parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from dotenv import load_dotenv
load_dotenv()

from backend.db import session as db_session
from backend.db.models import User
from backend.utils.security import hash_password
from backend.config.settings import get_settings


def main() -> None:
    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)

    print("=" * 50)
    print("  Intrusence — Create Admin User")
    print("=" * 50)

    username = input("Username (min 3 chars): ").strip()
    if len(username) < 3:
        print("Error: Username must be at least 3 characters.")
        sys.exit(1)

    db = db_session.SessionLocal()
    try:
        existing = db.query(User).filter(User.username == username).first()
        if existing:
            print(f"Error: User '{username}' already exists.")
            sys.exit(1)

        password = getpass.getpass("Password (min 8 chars): ")
        if len(password) < 8:
            print("Error: Password must be at least 8 characters.")
            sys.exit(1)

        password_confirm = getpass.getpass("Confirm password: ")
        if password != password_confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

        user = User(
            username=username,
            password_hash=hash_password(password),
            role="admin",
        )
        db.add(user)
        db.commit()
        print(f"\n✓ Admin user '{username}' created successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
