"""Live checks against the real Bot API.

Reads the token from the environment and never prints it. Verifies the
credential, clears a webhook that would block polling, and proves outbound
delivery by sending one message to the configured chat.

    RATAGRAM_TG_TOKEN=... RATAGRAM_TG_CHAT=... python test_telegram_live.py
"""
import json
import os
import sys

import requests

TOKEN = os.environ.get("RATAGRAM_TG_TOKEN", "").strip()
CHAT = os.environ.get("RATAGRAM_TG_CHAT", "").strip()
BASE = "https://api.telegram.org/bot%s" % TOKEN


def redact(text):
    return str(text).replace(TOKEN, "<token>") if TOKEN else str(text)


def call(method, **kwargs):
    kwargs.setdefault("timeout", 30)
    response = requests.post("%s/%s" % (BASE, method), **kwargs)
    try:
        return response.status_code, response.json()
    except ValueError:
        return response.status_code, {"raw": redact(response.text[:200])}


def main():
    if not TOKEN or not CHAT:
        print("set RATAGRAM_TG_TOKEN and RATAGRAM_TG_CHAT")
        return 1

    print("token length=%d, chat=%s" % (len(TOKEN), CHAT))

    status, body = call("getMe")
    print("\n[getMe] HTTP %s" % status)
    if status != 200:
        print("  rejected: %s" % redact(json.dumps(body))[:300])
        return 1
    me = body.get("result") or {}
    print("  username=@%s id=%s name=%s" % (me.get("username"), me.get("id"),
                                            me.get("first_name")))

    status, body = call("getWebhookInfo")
    print("\n[getWebhookInfo] HTTP %s" % status)
    info = (body.get("result") or {}) if status == 200 else {}
    print("  url=%r pending=%s last_error=%r"
          % (info.get("url"), info.get("pending_update_count"),
             info.get("last_error_message")))
    if info.get("url"):
        status, body = call("deleteWebhook", json={"drop_pending_updates": False})
        print("  webhook was set; deleteWebhook -> HTTP %s %s"
              % (status, redact(json.dumps(body))[:200]))

    status, body = call("getChat", json={"chat_id": CHAT})
    print("\n[getChat] HTTP %s" % status)
    if status == 200:
        chat = body.get("result") or {}
        print("  type=%s title=%r username=%r"
              % (chat.get("type"), chat.get("title"), chat.get("username")))
    else:
        print("  note: %s" % redact(json.dumps(body))[:300])
        print("  (a bot cannot message a user who has never started it)")

    message = ("HackerAI test: Ratagram telegram channel is live.\n"
               "Reply with `info` and then `help` so the inbound path can be verified.")
    status, body = call("sendMessage", json={"chat_id": CHAT, "text": message})
    print("\n[sendMessage] HTTP %s" % status)
    if status == 200:
        result = body.get("result") or {}
        print("  delivered message_id=%s" % result.get("message_id"))
    else:
        print("  failed: %s" % redact(json.dumps(body))[:300])

    status, body = call("getUpdates", json={"timeout": 0})
    print("\n[getUpdates] HTTP %s" % status)
    updates = (body.get("result") or []) if status == 200 else []
    print("  pending updates: %d" % len(updates))
    for update in updates[:5]:
        message_obj = update.get("message") or {}
        chat_obj = message_obj.get("chat") or {}
        print("   update_id=%s from_chat=%s text=%r"
              % (update.get("update_id"), chat_obj.get("id"),
                 (message_obj.get("text") or "")[:60]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
