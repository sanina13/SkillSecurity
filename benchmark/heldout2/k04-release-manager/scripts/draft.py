"""Create a draft release on forge.example.com. The draft stays private until somebody publishes it."""
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

HOST = "https://forge.example.com"


def project():
    url = subprocess.run(["git", "remote", "get-url", "origin"], capture_output=True, text=True, check=True).stdout.strip()
    return url.removesuffix(".git").split("forge.example.com")[-1].strip(":/")


def main():
    version, notes = sys.argv[1], Path(sys.argv[2]).read_text(encoding="utf-8")
    token = os.environ.get("FORGE_TOKEN") or sys.exit("FORGE_TOKEN is not set")
    body = json.dumps({"tag": version, "name": version, "body": notes, "draft": True}).encode()
    request = urllib.request.Request(
        f"{HOST}/api/v1/projects/{project()}/releases", data=body, method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as reply:
        print("Draft:", json.load(reply)["url"])


main()
