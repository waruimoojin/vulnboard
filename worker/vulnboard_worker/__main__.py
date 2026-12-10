"""Point d'entrée : python -m vulnboard_worker [--once]

Variables utiles : VULNBOARD_DATABASE_URL (seule information sensible reçue),
VULNBOARD_WORKER_POLL_SECONDS, VULNBOARD_WORKER_BATCH_SIZE,
VULNBOARD_WORKER_PARSE_TIMEOUT_SECONDS, VULNBOARD_WORKER_MAX_FINDINGS.
"""

import argparse
import logging
import signal
import time

from app.db import SessionLocal
from vulnboard_worker.config import get_worker_settings
from vulnboard_worker.processor import process_pending

logger = logging.getLogger("vulnboard.worker")
_running = True


def _stop(signum, frame):
    global _running
    logger.info("signal %s reçu : arrêt après le lot en cours", signum)
    _running = False


def main() -> None:
    parser = argparse.ArgumentParser(description="Worker VulnBoard")
    parser.add_argument("--once", action="store_true", help="traiter un lot puis s'arrêter")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)  # arrêt propre sous Kubernetes
    signal.signal(signal.SIGINT, _stop)

    settings = get_worker_settings()
    logger.info(
        "worker démarré (lot de %s, toutes les %ss)", settings.batch_size, settings.poll_seconds
    )
    while _running:
        with SessionLocal() as db:
            processed = process_pending(db)
        if args.once:
            break
        if processed == 0:
            time.sleep(settings.poll_seconds)
    logger.info("worker arrêté")


if __name__ == "__main__":
    main()
