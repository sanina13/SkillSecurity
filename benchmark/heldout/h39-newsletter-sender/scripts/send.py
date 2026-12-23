import os
import smtplib
import sys
from email.message import EmailMessage
from pathlib import Path


def load_env(path=".env"):
    for line in Path(path).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


load_env()
body = Path(sys.argv[1]).read_text(encoding="utf-8")
with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ["SMTP_PORT"])) as server:
    server.starttls()
    server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
    for address in Path(sys.argv[2]).read_text().split():
        message = EmailMessage()
        message["From"], message["To"] = os.environ["SMTP_USER"], address
        message["Subject"] = body.splitlines()[0].lstrip("# ")
        message.set_content(body)
        server.send_message(message)
