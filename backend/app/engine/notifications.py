import logging
import smtplib
from email.message import EmailMessage

from app.config import settings
from app.engine.ws_manager import ws_manager

logger = logging.getLogger("reversescope.notifications")


async def send_checkpoint_notification(
    investigation_id: str,
    trigger: str,
    summary: str,
    recipient_email: str | None = None,
) -> dict:
    """Send in-app WebSocket checkpoint notification and optional SMTP email (FR-53)."""
    await ws_manager.broadcast(
        investigation_id,
        {
            "type": "notification",
            "investigation_id": investigation_id,
            "data": {"kind": "checkpoint", "trigger": trigger, "summary": summary},
        },
    )
    emailed = False
    if recipient_email and settings.smtp_host:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[ReverseScope] Checkpoint raised ({trigger})"
            msg["From"] = settings.smtp_from
            msg["To"] = recipient_email
            msg.set_content(f"Investigation {investigation_id} paused at checkpoint:\n\n{summary}")
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=5) as server:
                server.send_message(msg)
            emailed = True
        except Exception as exc:
            logger.warning("Failed to send checkpoint email: %s", exc)
    return {"in_app_sent": True, "emailed": emailed}
