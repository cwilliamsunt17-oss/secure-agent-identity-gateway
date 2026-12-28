"""Short-lived synthetic demo access tokens, not a real OAuth grant flow.

Never post token output in screenshots, commits, CI logs, or LinkedIn.
"""
import argparse
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_gateway.config import Settings
from agent_gateway.demo_identity import mint_demo_token, PERSONAS

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("persona", choices=PERSONAS)
    args = parser.parse_args()
    print(mint_demo_token(Settings.from_env(), args.persona))
