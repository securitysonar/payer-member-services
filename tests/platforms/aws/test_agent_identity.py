"""The agent's identity check: two valid tokens for the same member, or anonymous."""

import base64
import json

import pytest
from aws_helpers import OTHER_KEY, make_access_token, make_token
from member_services import identity as ident

HEADER = ident.ID_TOKEN_HEADER


def headers(access=None, id_token=None, auth_key="Authorization"):
    h = {}
    if access is not None:
        h[auth_key] = f"Bearer {access}"
    if id_token is not None:
        h[HEADER] = id_token
    return h


def unsigned(claims: dict) -> str:
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    return f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}."


def test_valid_pair_gives_the_member():
    token = make_token("M1001")
    who = ident.from_headers(headers(make_access_token("M1001"), token))
    assert (who.member_id, who.sub, who.id_token) == ("M1001", "sub-M1001", token)
    assert who.is_authenticated


def test_header_names_are_case_insensitive():
    h = {"authorization": f"bearer {make_access_token()}", HEADER.lower(): make_token()}
    assert ident.from_headers(h).member_id == "M1001"


def test_id_token_not_in_repr():
    token = make_token("M1001")
    who = ident.from_headers(headers(make_access_token(), token))
    assert token not in repr(who)


# The attack an earlier review found: own valid access token + someone else's ID token.
ATTACKS = {
    "another_members_genuine_id_token": lambda: (make_access_token("M1001"), make_token("M1002")),
    "forged_id_token_other_key": lambda: (make_access_token(), make_token("M1002", key=OTHER_KEY)),
    "unsigned_id_token": lambda: (
        make_access_token(),
        unsigned({"sub": "sub-M1001", "token_use": "id", "custom:member_id": "M1002"}),
    ),
    "tampered_id_token": lambda: (make_access_token(), _tamper(make_token("M1001"))),
    "access_token_other_key": lambda: (make_access_token(key=OTHER_KEY), make_token()),
    "access_token_wrong_client": lambda: (make_access_token(client_id="other"), make_token()),
    "id_token_wrong_audience": lambda: (make_access_token(), make_token(aud="other")),
    "id_token_as_access_token": lambda: (make_token(), make_token()),
    "access_token_as_id_token": lambda: (make_access_token(), make_access_token()),
    "expired_id_token": lambda: (make_access_token(), make_token(exp=1, iat=0)),
    "expired_access_token": lambda: (make_access_token(exp=1, iat=0), make_token()),
    "wrong_issuer": lambda: (make_access_token(), make_token(iss="https://example.com/pool")),
    "hs256_id_token": lambda: (
        make_access_token(), make_token(key="secret-secret-secret-secret-secret!", alg="HS256")
    ),
    "id_token_without_member": lambda: (
        make_access_token(), make_token(drop=("custom:member_id",))
    ),
}


def _tamper(token: str) -> str:
    h, p, s = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["custom:member_id"] = "M1002"
    p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{h}.{p2}.{s}"


@pytest.mark.parametrize("case", sorted(ATTACKS))
def test_attack_gives_anonymous(case):
    access, id_token = ATTACKS[case]()
    assert ident.from_headers(headers(access, id_token)) is ident.ANONYMOUS


@pytest.mark.parametrize(
    "h",
    [
        None,
        {},
        headers(make_access_token(), None),
        headers(None, make_token()),
        headers(make_access_token(), ""),
        {"Authorization": make_access_token(), HEADER: make_token()},  # no "Bearer "
    ],
)
def test_missing_pieces_give_anonymous(h):
    assert ident.from_headers(h) is ident.ANONYMOUS
