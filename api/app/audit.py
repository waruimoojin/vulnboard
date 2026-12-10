from sqlalchemy.orm import Session

from app.models import AuditLog, User


def audit(
    db: Session,
    actor: User | None,
    action: str,
    target: str | None = None,
    details: dict | None = None,
) -> None:
    """Ajoute une entrée au journal d'audit (commit fait par l'appelant)."""
    db.add(
        AuditLog(
            actor_id=actor.id if actor else None, action=action, target=target, details=details
        )
    )
