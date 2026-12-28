"""Provision local-only test key; no token or key is committed."""
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_gateway.config import Settings
from agent_gateway.crypto import generate_demo_key

if __name__ == "__main__":
    config = Settings.from_env()
    if config.mode != "demo":
        raise SystemExit("Only for demo mode")
    generate_demo_key(config.demo_key_path)
    print(f"Created private demo key at {config.demo_key_path} (gitignored).")
