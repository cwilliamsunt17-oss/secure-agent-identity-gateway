"""Optional real LLM-backed CLI. Run with synthetic data only."""
import argparse
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_gateway.agent import Agent
from agent_gateway.client import MCPClient
from agent_gateway.config import Settings
from agent_gateway.demo_identity import mint_demo_token

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("question", help="Question about synthetic documents")
    p.add_argument("--allow-request-proposals", action="store_true", help="Human must confirm each pending request")
    a = p.parse_args()
    token = mint_demo_token(Settings.from_env(), "alice")
    gateway = MCPClient("http://127.0.0.1:8000/mcp", token)
    agent = Agent(gateway, allow_request_proposals=a.allow_request_proposals)
    print(agent.ask_llm(a.question))
