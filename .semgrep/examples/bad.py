# Exemples testés par `semgrep --test .semgrep/` : chaque règle doit attraper le mauvais
# cas (ruleid) et laisser passer le bon (ok).
import jwt
import sqlalchemy


def sql(db, user_id):
    # ruleid: vulnboard-sql-built-from-string
    db.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: vulnboard-sql-built-from-string
    sqlalchemy.text("SELECT * FROM users WHERE id = %s" % user_id)
    # ok: vulnboard-sql-built-from-string
    db.execute(sqlalchemy.text("SELECT * FROM users WHERE id = :id"), {"id": user_id})


def tokens(token, key):
    # ruleid: vulnboard-jwt-decode-unsafe
    jwt.decode(token, key)
    # ruleid: vulnboard-jwt-decode-unsafe
    jwt.decode(token, key, algorithms=["HS256"], options={"verify_signature": False})
    # ok: vulnboard-jwt-decode-unsafe
    jwt.decode(token, key, algorithms=["HS256"])
