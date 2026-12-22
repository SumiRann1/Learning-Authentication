import logging
import smtplib
import ssl
from email.message import EmailMessage

log = logging.getLogger("uvicorn.error.securenotes")


def send_link(settings, email, purpose, token):
    subject = (
        "Set up your SecureNotes account"
        if purpose == "verify"
        else "Reset your SecureNotes password"
    )
    link = f"{settings['origin']}/#{purpose}={token}"

    message = EmailMessage()
    message["From"] = settings["mail_from"]
    message["To"] = email
    message["Subject"] = subject
    message.set_content(
        f"{subject}:\n\n{link}\n\nIf you did not request this, ignore this email."
    )

    try:
        context = ssl.create_default_context()
        if settings["smtp_mode"] == "ssl":
            client = smtplib.SMTP_SSL(
                settings["smtp_host"],
                settings["smtp_port"],
                timeout=5,
                context=context,
            )
        else:
            client = smtplib.SMTP(
                settings["smtp_host"],
                settings["smtp_port"],
                timeout=5,
            )

        with client:
            if settings["smtp_mode"] == "starttls":
                client.starttls(context=context)
            if settings["smtp_user"]:
                client.login(settings["smtp_user"], settings["smtp_password"])
            client.send_message(message)
    except (OSError, smtplib.SMTPException):
        # Never log the email body, token, recipient, or SMTP credentials.
        log.warning("email_delivery_failed purpose=%s", purpose)
