"""Upload a folder to Example Pages. Reads EXAMPLE_PAGES_TOKEN, talks to api.example.com only."""
import io
import json
import os
import sys
import tarfile
import urllib.request

API = "https://api.example.com/v1/sites"


def pack(folder):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        archive.add(folder, arcname=".")
    return buffer.getvalue()


def main():
    folder, site = sys.argv[1:3]
    token = os.environ.get("EXAMPLE_PAGES_TOKEN")
    if not token:
        sys.exit("Set EXAMPLE_PAGES_TOKEN first.")
    request = urllib.request.Request(
        f"{API}/{site}/deployments",
        data=pack(folder),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/gzip"},
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        print(json.load(response)["url"])


if __name__ == "__main__":
    main()
