"""Writable state is separate from immutable application code."""
import os
from pathlib import Path

def data_root() -> Path:
    path = Path(os.getenv("NETFUSION_DATA_DIR", "./runtime-data")).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path

def data_dir(name: str) -> Path:
    # Used only with static developer-selected names, never request paths.
    if not name.isidentifier():
        raise ValueError("Invalid state directory")
    path = data_root() / name
    path.mkdir(exist_ok=True, mode=0o700)
    return path

def knowledge_db_url() -> str:
    return os.getenv("UTKG_DB_URL") or ("sqlite:///" + (data_dir("knowledge") / "utkg.db").as_posix())
