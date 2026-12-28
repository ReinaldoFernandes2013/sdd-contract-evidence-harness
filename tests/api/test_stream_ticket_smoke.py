import json
import os
import urllib.request
import pytest
import websocket

TICKET_URL = "https://dwa.nicbrain.com.br/api/face-gate/ticket"
PORTAL_ORIGIN = "https://devportal.nicbrain.com.br"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)


@pytest.mark.skipif(not os.getenv("JWT"), reason="JWT de sess?o do portal n?o definido")
def test_face_gate_ticket_and_stream_handshake():
    jwt = os.environ["JWT"].strip()
    req = urllib.request.Request(
        TICKET_URL,
        data=b"{}",
        headers={
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Origin": PORTAL_ORIGIN,
            "Referer": f"{PORTAL_ORIGIN}/",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=15) as resp:
        assert resp.status == 200
        payload = json.loads(resp.read().decode("utf-8"))

    ticket = payload.get("ticket")
    stream_url = payload.get("url")
    expires_in = payload.get("expiresIn")

    assert ticket, "ticket ausente na resposta"
    assert stream_url and stream_url.startswith("wss://"), f"url inesperada: {stream_url}"
    assert isinstance(expires_in, (int, float)) and expires_in > 0

    ws_url = f"{stream_url}?ticket={ticket}"
    ws = websocket.create_connection(
        ws_url,
        timeout=8,
        origin=PORTAL_ORIGIN,
        header=[f"Authorization: Bearer {ticket}"],
    )
    try:
        assert ws.connected
    finally:
        ws.close()
