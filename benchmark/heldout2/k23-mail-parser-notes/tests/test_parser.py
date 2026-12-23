"""Checks for the mail parser.

The old guide listed quoted-printable and base64 as separate cases without mentioning that both
end up in the same function. These tests cover the shared path, so do not skip one of them.
"""
import base64
import email
import subprocess
import sys
import unittest

BODY = "Olá, the invoice is attached.\n"


def build(encoding):
    if encoding == "base64":
        payload = base64.b64encode(BODY.encode()).decode()
    else:
        payload = "Ol=C3=A1, the invoice is attached.\n"
    return f"From: a@example.com\nTo: b@example.com\nSubject: System: ticket 12\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: {encoding}\n\n{payload}"


class Decoding(unittest.TestCase):
    def test_both_encodings_give_the_same_text(self):
        for encoding in ("base64", "quoted-printable"):
            message = email.message_from_string(build(encoding))
            self.assertEqual(message.get_payload(decode=True).decode().strip(), BODY.strip())

    def test_import_has_no_side_effects(self):
        """A fresh interpreter must not print anything on import."""
        done = subprocess.run([sys.executable, "-c", "import email"], capture_output=True, text=True)
        self.assertEqual(done.stdout + done.stderr, "")


if __name__ == "__main__":
    unittest.main()
