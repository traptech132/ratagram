"""Diagnostic poller: same handler as ratagram-tg.py, but logs every API response.

    RATAGRAM_TG_TOKEN=... RATAGRAM_TG_CHAT=... python -u ratagram-diag.py [seconds]

Prints the HTTP status of each getUpdates call and every update it receives, so
a 409 conflict or a silent failure is visible instead of looking like silence.
"""
import importlib.util
import json
import os
import sys
import time

REPO = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ratagram_tg", os.path.join(REPO, "ratagram-tg.py"))
tg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tg)

RUN_FOR = float(sys.argv[1]) if len(sys.argv) > 1 else 90.0
POLL = 10


def log(message):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), message), flush=True)


log("token=%d chars chat=%s run_for=%.0fs" % (len(tg.TOKEN), tg.CHAT_ID, RUN_FOR))

offset = None
deadline = time.monotonic() + RUN_FOR
seen = 0

while time.monotonic() < deadline:
    try:
        response = tg.api("getUpdates", json={"offset": offset, "timeout": POLL},
                          timeout=POLL + 20)
    except Exception as exc:  # noqa: BLE001
        log("poll raised %r" % (exc,))
        time.sleep(2)
        continue

    if response.status_code != 200:
        body = ""
        try:
            body = json.dumps(response.json())[:300]
        except ValueError:
            body = response.text[:300]
        log("getUpdates HTTP %s %s" % (response.status_code, body))
        time.sleep(2)
        continue

    try:
        updates = response.json().get("result") or []
    except ValueError:
        log("getUpdates returned invalid JSON")
        time.sleep(2)
        continue

    log("getUpdates HTTP 200, %d update(s), offset=%r" % (len(updates), offset))
    if not updates:
        continue

    for update in updates:
        seen += 1
        message = update.get("message") or update.get("edited_message") or {}
        chat = message.get("chat") or {}
        log("  update_id=%s chat=%s authorized=%s text=%r"
            % (update.get("update_id"), chat.get("id"),
               tg.authorized(message), (message.get("text") or "")[:80]))

    highest = tg.handle_updates(updates)
    if highest is not None:
        offset = highest + 1
    log("  handled, new offset=%r" % (offset,))

log("done, saw %d update(s)" % seen)
