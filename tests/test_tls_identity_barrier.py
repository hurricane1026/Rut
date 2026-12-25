#!/usr/bin/env python3
"""Build two private identities and exercise the TLS generation barrier."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="rut-tls-barrier-") as directory:
    root = Path(directory)
    subprocess.run([sys.argv[1], directory], check=True)
    identities = []
    for name in ("first", "second"):
        path = root / f"{name}-identity.pem"
        path.write_bytes((root / f"{name}.pem").read_bytes() +
                         (root / f"{name}-key.pem").read_bytes())
        os.chmod(path, 0o600)
        identities.append(str(path))
    subprocess.run([sys.argv[2], *identities], check=True)
