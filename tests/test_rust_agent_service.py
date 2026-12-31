"""Server boundaries shared by agent dispatch, Studio and the network guard."""
import base64
import hashlib
import hmac
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from cleaner.agent_service import AgentRefused
from cleaner.core.agent import coverage, walk
from cleaner.egress import studio_oidc
from cleaner.egress.watch import EgressRefused, Watch
from cleaner.native import rust


def test_cache_matching_version_eviction_and_deleted_chat():
    cache = rust.AgentStateCache()
    states = [SimpleNamespace(cache_lease=SimpleNamespace(active=True)) for _ in range(3)]
    cache.remember("A", 1, states[0], 2)
    cache.remember("B", 2, states[1], 2)
    assert cache.lookup("A", 1) is states[0]
    assert cache.lookup("B", 3) is None
    cache.remember("C", 1, states[2], 2)
    assert "B" not in cache and "A" in cache
    cache.remember("A", 0, None, 2)
    states[0].cache_lease.active = False
    cache.remember("A", 2, states[0], 2)
    assert "A" not in cache


def test_schema_and_data_subtrees_use_the_same_protocol_rules():
    schema = {"properties": {"cache_control": {"type": "string"}}}
    path = ("tools", 0, "function", "parameters")
    coverage.validate(schema, path, schema=True)
    with pytest.raises(ValueError, match="invalid_cache_control"):
        coverage.validate(schema, ("metadata",))
    payload = {"type": "keep", "phone": 79161234567, "parts": ["one", "two"]}

    def clean(value):
        return "Телефон <PHONE_1>" if value == "Телефон +79161234567" else value.upper()

    cleaned = walk.strings(payload, clean, frozenset({"type"}))
    assert cleaned == {"type": "keep", "phone": "<PHONE_1>", "parts": ["ONE", "TWO"]}


def test_revoking_a_stale_key_selection_is_rejected_before_any_writes():
    active = [SimpleNamespace(id="old", disabled=False), SimpleNamespace(id="new", disabled=False)]
    writes = []
    repo = SimpleNamespace(api_keys=lambda user: active, disable_api_keys=lambda user: writes.append(user) or 2,
                           audit=lambda event, user, **kwargs: writes.append((event, user, kwargs)))
    assert not rust.web_key_revoke_all(repo, "owner", "old")
    assert writes == []
    assert rust.web_key_revoke_all(repo, "owner", "new,old")
    assert writes == ["owner", ("api_keys_revoked_all", "owner", {"keys": 2})]


def test_receipt_lookup_rechecks_after_finalization_and_never_uses_another_context():
    caller = SimpleNamespace(key=SimpleNamespace(upstream="client", id="key"), user=SimpleNamespace(id="owner"))
    chat = SimpleNamespace(kind="client", user_id="owner")
    completed = {"delivery": "not_sent"}
    replies = iter([None, completed])
    repo = SimpleNamespace(chat=lambda _: chat, agent_receipt=lambda *_: next(replies))
    service = SimpleNamespace(receipt_pending=lambda *_: False)
    assert rust.agent_sent(repo, service, caller, "chat", "request") == {
        "delivery": "not_sent", "messages": [], "tools": 0, "counts": {},
    }
    chat.user_id = "someone-else"
    with pytest.raises(AgentRefused) as refused:
        rust.agent_sent(repo, service, caller, "chat", "request")
    assert (refused.value.status, refused.value.reason) == (404, "chat")


def test_address_cache_refresh_and_expiration_do_not_authorize_another_port():
    now = [10.0]
    guard = Watch(lambda: [("synthetic.example", 8443)], lambda *_: None, now=lambda: now[0])
    guard._remember("synthetic.example", {"::ffff:192.0.2.3", "2001:db8::1"})
    now[0] += 300
    guard._remember("synthetic.example", {"192.0.2.3"})
    now[0] += 300
    guard.hook("socket.connect", (None, ("192.0.2.3", 8443)))
    for address in [("192.0.2.3", 443), ("2001:db8::1", 8443)]:
        with pytest.raises(EgressRefused):
            guard.hook("socket.connect", (None, address))


def test_oidc_challenge_and_claims_are_bound_to_this_login():
    oidc = studio_oidc.StudioOIDC("https://studio.example", "https://cleaner.example/callback", "s" * 43)
    verifier = "synthetic_verifier_" * 3
    params = parse_qs(urlsplit(oidc.authorize("state", "nonce", verifier)).query)
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    assert params["code_challenge"] == [expected]
    access = b"a" * 43
    claims = {"iat": 1000, "exp": 1300, "nonce": "nonce",
              "at_hash": base64.urlsafe_b64encode(hashlib.sha256(access).digest()[:16]).decode().rstrip("=")}

    def validate(values, now=1100):
        rust.oidc_claims(values, now, b"nonce", access, "cleaner", hmac.compare_digest)

    validate(claims)
    validate(claims, 970)
    for change in ({"iat": True}, {"iat": 1000.0}, {"exp": 1301}, {"exp": 2**100}, {"nonce": "previous"},
                   {"at_hash": "different"}, {"azp": "other"}, {"nbf": 0}):
        with pytest.raises(ValueError):
            validate(claims | change)
    with pytest.raises(ValueError):
        validate(claims, 1330)


def test_oidc_requires_one_eligible_signing_key_and_verified_manual_proof():
    header = {"alg": "RS256", "kid": "id"}
    kid = rust.oidc_kid(header)
    key = {"kty": "RSA", "kid": "id"}
    assert rust.oidc_key({"keys": [key | {"use": "enc"}, key]}, kid) == key
    with pytest.raises(ValueError):
        rust.oidc_key({"keys": [key, key]}, kid)
    with pytest.raises(ValueError):
        rust.oidc_kid(header | {"crit": []})
    token = "sm1_" + "x" * 43
    secret = b"s" * 43
    proof = hmac.new(secret, token.encode(), hashlib.sha256).hexdigest()
    assert rust.oidc_manual(f"{token}.{proof}", secret, "sm1_") == token
    assert rust.oidc_manual(f"{token}.{proof}", b"other", "sm1_") is None
    assert rust.oidc_manual(f"{token}.{proof.upper()}", secret, "sm1_") is None
