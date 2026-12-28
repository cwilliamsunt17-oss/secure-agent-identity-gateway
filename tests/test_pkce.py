from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from agent_gateway.pkce import pkce_pair, authorize_url, exchange_code, validate_metadata


def test_pkce_s256_challenge_nonrepeating():
    verifier, challenge = pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert 40 <= len(challenge) <= 60
    assert challenge != pkce_pair()[1]


def test_authorization_resource_state_and_challenge():
    url = authorize_url("https://idp.example/authorize", client_id="test-client",
                        redirect_uri="http://127.0.0.1:8765/callback", scopes=["docs:read"],
                        resource="https://mcp.example/mcp", challenge="test-challenge", state="random")
    qs = parse_qs(urlparse(url).query)
    assert qs["response_type"] == ["code"]
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["resource"] == ["https://mcp.example/mcp"]
    assert qs["state"] == ["random"]


def test_metadata_requires_pkce_s256():
    metadata = {"issuer": "https://idp.example", "authorization_endpoint": "https://idp.example/authorize",
                "token_endpoint": "https://idp.example/token", "code_challenge_methods_supported": ["S256"]}
    validate_metadata(metadata, "https://idp.example")
    metadata["code_challenge_methods_supported"] = []
    with pytest.raises(ValueError, match="PKCE"):
        validate_metadata(metadata, "https://idp.example")


def test_token_exchange_sends_resource_and_verifier():
    observed = {}
    def handler(request):
        observed["body"] = request.content.decode("utf-8")
        return httpx.Response(200, json={"access_token": "fake-testing-token", "token_type": "Bearer"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        value = exchange_code("https://idp.example/token", code="short-code", verifier="private-verifier",
                              client_id="public-client", redirect_uri="http://127.0.0.1:8765/callback",
                              resource="https://mcp.example/mcp", http=http)
    assert value == "fake-testing-token"
    assert "code_verifier=private-verifier" in observed["body"]
    assert "resource=https%3A%2F%2Fmcp.example%2Fmcp" in observed["body"]


def test_no_plain_http_token_endpoint():
    with pytest.raises(ValueError, match="HTTPS"):
        exchange_code("http://idp.local/token", code="x", verifier="y", client_id="z",
                      redirect_uri="http://127.0.0.1/cb", resource="https://mcp.example/mcp")
