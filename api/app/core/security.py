"""Primitives de sécurité : hachage des mots de passe, JWT et tokens d'API."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import get_settings

_hasher = PasswordHasher()  # argon2id, paramètres recommandés par la librairie

# Hash factice : on vérifie quand même un mot de passe quand l'utilisateur n'existe pas,
# pour que le temps de réponse ne révèle pas quels e-mails existent (énumération).
_DUMMY_HASH = _hasher.hash("vulnboard-dummy-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_access_token(subject: str, role: str) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "type": "access",
    }
    return jwt.encode(
        payload, settings.jwt_secret.get_secret_value(), algorithm=settings.jwt_algorithm
    )


def decode_access_token(token: str) -> dict:
    """Décode un JWT. Lève jwt.PyJWTError si le token est invalide.

    L'algorithme est imposé côté serveur : un token signé avec "none" ou un autre
    algorithme est refusé (T02).
    """
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.jwt_secret.get_secret_value(),
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "iat", "sub"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("type de token inattendu")
    return payload


def generate_api_token() -> tuple[str, str]:
    """Génère un token d'API. Retourne (token en clair, empreinte à stocker).

    Le token en clair n'est montré qu'une fois ; seule l'empreinte SHA-256 est stockée (T03).
    SHA-256 suffit ici car le token est aléatoire et long (pas un mot de passe humain).
    """
    token = "vb_" + secrets.token_urlsafe(32)
    return token, hash_api_token(token)


def hash_api_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
