"""Create private initial configuration without replacing existing bytes."""
import os
import secrets
import uuid
from pathlib import Path

_REQUIRED = ("NETFUSION_PROJECT_ID", "NETFUSION_OWNER_ID", "NETFUSION_OWNER_EMAIL",
             "NETFUSION_OWNER_PASSWORD", "NF_AUTH_SECRET", "NETFUSION_SERVICE_TOKEN")
_MANAGED_REQUIRED = ("NF_MYSQL_ROOT_PASSWORD", "NF_POSTGRES_PASSWORD")
_CONFIG_ERROR = ("Private .env is incomplete or unreadable. Existing configuration and data are preserved. "
                 "Recover the original configuration from backup; do not generate replacement credentials for existing data.")


def read_private_config(path, *, managed=False):
    """Validate required values, never print them or regenerate existing keys."""
    try:
        if path.stat().st_size > 65536:
            raise ValueError()
        values = {}
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, separator, value = line.partition("=")
            if not separator or not key or key in values:
                raise ValueError()
            values[key] = value
        required = _REQUIRED + (_MANAGED_REQUIRED if managed else ())
        if any(not values.get(key, "").strip() for key in required):
            raise ValueError()
        return values
    except (OSError, UnicodeError, ValueError):
        raise RuntimeError(_CONFIG_ERROR) from None


def new_config():
    return {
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


def _promote_new(staged, path):
    # Windows rename fails when the destination exists. POSIX rename would
    # overwrite it, so link the complete sibling file exclusively instead.
    # Both promote only complete, flushed bytes and never replace a winner.
    if os.name == "nt":
        staged.rename(path)
    else:
        os.link(staged, path)


def publish_new_config(path, config):
    staged = path.with_name(path.name + ".initializing-" + uuid.uuid4().hex)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for k, v in config.items():
                f.write(f"{k}={v}\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            _promote_new(staged, path)
        except FileExistsError:
            return False
        return True
    finally:
        staged.unlink(missing_ok=True)


def require_new_workspace(path):
    # A missing key file is not proof that the local workspace is new. Never
    # generate unrelated credentials over already existing database/evidence
    # state. Prepared code/dependency caches alone are safe for first setup.
    for relative in ("private-databases", "runtime/evidence", "runtime/legacy.db", "runtime-data"):
        state = path.parent / relative
        if os.path.lexists(state):
            raise RuntimeError("Private .env is missing but existing local data was found. "
                               "Restore the original configuration from backup; no data or credentials were changed.")


def main():
    path = Path(__file__).resolve().parent.parent / ".env"
    try:
        if path.exists():
            read_private_config(path)
            print("Existing .env preserved. Local credentials remain unchanged.")
            return
        require_new_workspace(path)
        config = new_config()
        if not publish_new_config(path, config):
            read_private_config(path)
            print("Existing .env preserved. Local credentials remain unchanged.")
            return
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    print("Created private local configuration. Keep .env private.")
    print("Login:", config["NETFUSION_OWNER_EMAIL"])
    print("Password:", config["NETFUSION_OWNER_PASSWORD"])


if __name__ == "__main__":
    main()
