"""Commandes d'administration.

Création du premier admin (le mot de passe est demandé, jamais passé en argument,
pour ne pas finir dans l'historique du shell) :

    python -m app.cli create-admin admin@vulnboard.io
    python -m app.cli init-db
"""

import getpass
import sys

from sqlalchemy import select

from app.core.security import hash_password
from app.db import Base, SessionLocal, engine
from app.models import Role, User


def init_db() -> None:
    Base.metadata.create_all(engine)
    print("Tables créées.")


def create_admin(email: str) -> None:
    password = getpass.getpass("Mot de passe (12 caractères minimum) : ")
    if len(password) < 12:
        sys.exit("Mot de passe trop court.")
    if password != getpass.getpass("Confirmation : "):
        sys.exit("Les mots de passe ne correspondent pas.")
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == email.lower())):
            sys.exit("Cet utilisateur existe déjà.")
        db.add(User(email=email.lower(), password_hash=hash_password(password), role=Role.admin))
        db.commit()
    print(f"Admin {email} créé.")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["init-db"]:
            init_db()
        case ["create-admin", email]:
            create_admin(email)
        case _:
            sys.exit("Usage : python -m app.cli init-db | create-admin <email>")
