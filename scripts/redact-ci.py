"""Redact transient CI credentials from diagnostic logs; no source secrets printed."""
from pathlib import Path
import re
import sys
root = Path(__file__).resolve().parent.parent
secrets = []
env_file = root / ".env"
if env_file.exists():
    for line in env_file.read_text().splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        if any(x in key.upper() for x in ("PASSWORD", "SECRET", "TOKEN")) and len(value) >= 8:
            secrets.append(value)
for line in sys.stdin:
    for value in sorted(secrets, key=len, reverse=True):
        line = line.replace(value, "[REDACTED]")
    line = re.sub(r"(?i)Bearer\s+[^\s,;\"']+", "Bearer [REDACTED]", line)
    line = re.sub(r"(?i)(?:postgres(?:ql)?|mysql|redis)://[^\s]+", "[DATABASE_URL REDACTED]", line)
    sys.stdout.write(line)
