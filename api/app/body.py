"""Lecture défensive d'un corps JSON envoyé par une machine (T05, T15).

Les rapports de scan viennent de l'extérieur et peuvent être énormes ou piégés. Avant
même de les valider, on borne :
- la taille, en lisant le flux par morceaux et en coupant dès que la limite est dépassée
  (l'en-tête Content-Length peut mentir ou être absent) ;
- la profondeur d'imbrication, pour éviter les structures conçues pour épuiser la pile
  ou la mémoire.
"""

import json
from typing import Any

from fastapi import HTTPException, Request, status

from app.core.config import get_settings


async def read_limited_json(request: Request) -> Any:
    settings = get_settings()
    limit = settings.max_report_bytes

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise _too_large(limit)

    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise _too_large(limit)
        chunks.append(chunk)

    try:
        data = json.loads(b"".join(chunks))
    except (ValueError, RecursionError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "JSON invalide") from None

    if _depth(data) > settings.max_report_depth:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "JSON trop profondément imbriqué")
    return data


def _too_large(limit: int) -> HTTPException:
    return HTTPException(413, f"Rapport trop volumineux (max {limit} octets)")


def _depth(data: Any) -> int:
    """Profondeur d'imbrication, calculée sans récursion."""
    deepest = 0
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        node, depth = stack.pop()
        deepest = max(deepest, depth)
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return deepest
