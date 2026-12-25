import os, secrets, uuid
from pathlib import Path
base = Path(__file__).resolve().parent.parent
path = base / ".env"
if path.exists():
    print("Existing .env preserved. Local credentials remain unchanged.")
    raise SystemExit(0)
config = {
    "NETFUSION_PORT": "3000",
    "NETFUSION_PROJECT_ID": str(uuid.uuid4()),
    "NETFUSION_OWNER_ID": str(uuid.uuid4()),
    "NETFUSION_OWNER_EMAIL": "owner@netfusion.local",
    "NETFUSION_OWNER_PASSWORD": secrets.token_hex(16),
    "NF_MYSQL_PASSWORD": secrets.token_hex(24),
    "NF_MYSQL_ROOT_PASSWORD": secrets.token_hex(24),
    "NF_POSTGRES_PASSWORD": secrets.token_hex(24),
    "NF_AUTH_SECRET": secrets.token_hex(32),
    "NETFUSION_SERVICE_TOKEN": secrets.token_hex(32),
    "NETFUSION_EVIDENCE_KEY": secrets.token_hex(32),
}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    for k, v in config.items():
        f.write(f"{k}={v}\n")
print("Created private local configuration. Keep .env private.")
print("Login:", config["NETFUSION_OWNER_EMAIL"])
print("Password:", config["NETFUSION_OWNER_PASSWORD"])
