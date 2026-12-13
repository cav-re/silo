# Constructing a `Transport` never blocks on the network (grpc dials lazily),
# so these check the "should this even try to connect" decision on its own,
# without a server behind it.

import pytest

from burrow._transport import Transport
from burrow.errors import BurrowError


def transport(**options):
    """Constructs a transport and closes the channel it opened."""
    t = Transport(**options)
    t.close()
    return t


def test_an_api_key_over_a_bare_endpoint_with_no_scheme_is_refused():
    with pytest.raises(BurrowError, match="plaintext"):
        transport(endpoint="orchestrator.example.com:7070", api_key="secret")


def test_an_api_key_to_localhost_is_fine_with_no_tls_option():
    transport(endpoint="localhost:7070", api_key="secret")
    transport(endpoint="127.0.0.1:7070", api_key="secret")


def test_an_explicit_tls_choice_is_always_honoured_api_key_or_not():
    transport(endpoint="orchestrator.example.com:7070", api_key="secret", tls=False)
    transport(endpoint="orchestrator.example.com:7070", api_key="secret", tls=True)


def test_an_explicit_http_scheme_is_treated_as_the_callers_own_choice():
    transport(endpoint="http://orchestrator.example.com:7070", api_key="secret")


def test_an_https_endpoint_needs_no_api_key_opt_in():
    transport(endpoint="https://orchestrator.example.com", api_key="secret")


def test_no_api_key_at_all_is_never_refused_plaintext_or_not():
    transport(endpoint="orchestrator.example.com:7070")


def test_the_route_decides_where_exec_and_files_go():
    from burrow._transport import Direct, Transport

    direct = Transport(endpoint="localhost:7070")
    assert isinstance(direct.route("sbx_a"), Direct)
    relayed = Transport(endpoint="localhost:7070", route="orchestrator")
    assert relayed.route("sbx_a") is relayed


def test_an_unknown_route_is_refused():
    import pytest
    from burrow._transport import Transport
    from burrow.errors import BurrowError

    with pytest.raises(BurrowError):
        Transport(endpoint="localhost:7070", route="sideways")


def test_a_token_is_renewed_30_s_before_it_expires_or_halfway_through_a_shorter_life():
    from burrow._transport import _renew_in

    assert _renew_in(300_000, 0) == 270
    assert _renew_in(20_000, 0) == 10
    assert _renew_in(1_000, 2) == 0


class _ShortGrants:
    """Stands in for a Direct whose orchestrator issues tokens that last 0.2 s."""

    def __init__(self):
        self.issued = 0

    def grant(self):
        import time

        from burrow._pb import common_pb2

        grant = common_pb2.AccessGrant(
            token=f"token-{self.issued}", expires_at_unix_ms=int(time.time() * 1000) + 200
        )
        self.issued += 1
        return grant

    def _current(self, renew=False):
        return self.grant()


def test_an_open_stream_is_sent_a_fresh_token_before_the_one_in_force_expires():
    import time

    from burrow._pb import api_pb2
    from burrow._transport import _Renewing

    direct = _ShortGrants()
    start = api_pb2.WatchInput(start=api_pb2.WatchRequest(sandbox_id="sbx_a"))
    renewing = _Renewing(direct, api_pb2.WatchInput, iter([start]), direct.grant(), True)
    time.sleep(0.35)
    renewing.stop()
    sent = list(renewing)
    assert sent[0] == start
    renewals = [msg.renew.token for msg in sent if msg.WhichOneof("input") == "renew"]
    assert renewals[:2] == ["token-1", "token-2"]


def test_a_stream_whose_requests_have_ended_is_not_renewed():
    import time

    from burrow._pb import api_pb2
    from burrow._transport import _Renewing

    direct = _ShortGrants()
    start = api_pb2.ExecInput(start=api_pb2.ExecStart(sandbox_id="sbx_a"))
    renewing = _Renewing(direct, api_pb2.ExecInput, iter([start]), direct.grant(), False)
    time.sleep(0.25)
    assert list(renewing) == [start]
