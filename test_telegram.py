"""Tests for the Telegram control channel.

The existing suite only exercised `authorized()` with the network layer stubbed
out. This file covers the rest of what a channel needs to be usable: message
splitting, update-offset arithmetic, malformed API responses, and whether the
loop survives failures.

No bot token is required. The HTTP transport is replaced with a fake so the
tests are deterministic and offline; Section [7] (`--live`) is the only check
that touches the real API, and it proves the request path and error handling by
using an invalid token.

    python test_telegram.py [--live]
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

REPO = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, REPO)

os.environ.setdefault("RATAGRAM_TG_TOKEN", "123456:TESTTOKEN")
os.environ.setdefault("RATAGRAM_TG_CHAT", "111")

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    line = ("  PASS  " if ok else "  FAIL  ") + name
    if not ok and detail:
        line += "  -> " + str(detail)[:400].replace("\r", "")
    print(line)


spec = importlib.util.spec_from_file_location("ratagram_tg", os.path.join(REPO, "ratagram-tg.py"))
tg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tg)


class FakeResponse:
    def __init__(self, status=200, payload=None, raise_json=False):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self._raise_json = raise_json

    def json(self):
        if self._raise_json:
            raise ValueError("not json")
        return self._payload


class FakeAPI:
    """Records every call so tests can assert on what would have been sent."""

    def __init__(self):
        self.calls = []
        self.responses = []

    def __call__(self, method, **kwargs):
        self.calls.append((method, kwargs))
        if self.responses:
            return self.responses.pop(0)
        return FakeResponse(200, {"ok": True, "result": []})

    def methods(self):
        return [name for name, _ in self.calls]


# --------------------------------------------------------------------------- #
print("\n[1] authorization gate")
# --------------------------------------------------------------------------- #
real_api = tg.api

check("owner chat is authorized", tg.authorized({"chat": {"id": 111}}))
check("integer and string ids both match",
      tg.authorized({"chat": {"id": "111"}}) and tg.authorized({"chat": {"id": 111}}))
check("another chat is rejected", not tg.authorized({"chat": {"id": 222}}))
check("missing chat is rejected", not tg.authorized({}))
check("chat without an id is rejected", not tg.authorized({"chat": {}}))
check("username does not disturb the id match",
      tg.authorized({"chat": {"id": 111, "username": "222"}}))

# A gate must fail closed. With no configured chat every message has to be
# refused, otherwise an empty RATAGRAM_TG_CHAT would accept messages whose chat
# object is missing entirely.
saved_chat = tg.CHAT_ID
tg.CHAT_ID = ""
try:
    empty_chat_allows = tg.authorized({})
    empty_chat_allows_id = tg.authorized({"chat": {"id": ""}})
finally:
    tg.CHAT_ID = saved_chat
check("gate fails closed when no chat is configured", not empty_chat_allows,
      "authorized({}) returned True with CHAT_ID empty")
check("gate rejects an empty chat id", not empty_chat_allows_id)

# --------------------------------------------------------------------------- #
print("\n[2] message splitting")
# --------------------------------------------------------------------------- #
fake = FakeAPI()
tg.api = fake
tg.send_message("short")
check("short message is a single call", fake.methods() == ["sendMessage"], str(fake.methods()))
check("message targets the configured chat",
      fake.calls and fake.calls[0][1]["json"]["chat_id"] == saved_chat,
      str(fake.calls[:1]))

fake = FakeAPI()
tg.api = fake
body = "\n".join("line %04d padding" % i for i in range(1000))  # ~17 KB
tg.send_message(body)
sent = [call[1]["json"]["text"] for call in fake.calls]
check("long output is split into multiple messages", len(sent) > 1, "%d chunks" % len(sent))
check("every chunk respects the API limit",
      all(len(chunk) <= tg.MAX_MESSAGE for chunk in sent),
      str([len(chunk) for chunk in sent]))
check("no chunk is empty", all(chunk.strip() for chunk in sent),
      str([len(chunk) for chunk in sent]))
check("splitting loses no content",
      "".join(chunk.replace("\n", "") for chunk in sent).replace(" ", "")
      == body.replace("\n", "").replace(" ", ""),
      "content mismatch between input and chunks")
check("splits happen on line boundaries",
      all(not chunk.endswith(" ") for chunk in sent),
      repr([chunk[-20:] for chunk in sent[:3]]))

fake = FakeAPI()
tg.api = fake
tg.send_message("A" * (tg.MAX_MESSAGE * 2 + 7))  # one huge line, no newlines
sent = [call[1]["json"]["text"] for call in fake.calls]
check("a newline-free body still splits", len(sent) >= 3, "%d chunks" % len(sent))
check("newline-free chunks stay within the limit",
      all(len(chunk) <= tg.MAX_MESSAGE for chunk in sent),
      str([len(chunk) for chunk in sent]))

fake = FakeAPI()
tg.api = fake
tg.send_message("")
tg.send_message(None)
check("empty output sends nothing", fake.calls == [], str(fake.calls))

# A rate-limited chunk used to be dropped without a word, because the response
# object was never inspected. The operator then saw a reply that silently
# stopped halfway through a long command's output.
real_sleep = tg.time.sleep
slept = []
tg.time.sleep = lambda seconds: slept.append(seconds)
try:
    fake = FakeAPI()
    tg.api = fake
    fake.responses = [
        FakeResponse(429, {"ok": False, "error_code": 429,
                           "parameters": {"retry_after": 7}}),
        FakeResponse(200, {"ok": True}),
    ]
    tg.send_message("one chunk")
    check("a rate-limited chunk is retried", fake.methods() == ["sendMessage", "sendMessage"],
          str(fake.methods()))
    check("the advertised retry delay is honoured", slept and slept[0] == 7.0, str(slept))

    slept.clear()
    fake = FakeAPI()
    tg.api = fake
    fake.responses = [FakeResponse(429, {"parameters": {"retry_after": 1}}),
                      FakeResponse(429, {"parameters": {"retry_after": 1}}),
                      FakeResponse(429, {"parameters": {"retry_after": 1}})]
    tg.send_message("never accepted")
    check("retries are bounded", len(fake.calls) == 3, "%d attempts" % len(fake.calls))

    slept.clear()
    fake = FakeAPI()
    tg.api = fake
    fake.responses = [FakeResponse(400, {"ok": False})]
    tg.send_message("rejected")
    check("a non-429 rejection is not retried", len(fake.calls) == 1, str(fake.methods()))

    # "first" + 4000 B's is two chunks: the newline splits it before the limit.
    # The first is rejected outright; the second must still be attempted.
    fake = FakeAPI()
    tg.api = fake
    fake.responses = [FakeResponse(400, {"ok": False}), FakeResponse(200, {"ok": True})]
    tg.send_message("first\n" + "B" * tg.MAX_MESSAGE)
    check("a rejected chunk does not abort the rest", len(fake.calls) == 2,
          str(fake.methods()))
    check("the second chunk carried only the payload after the split",
          fake.calls[-1][1]["json"]["text"] == "B" * tg.MAX_MESSAGE,
          str(len(fake.calls[-1][1]["json"]["text"])))
finally:
    tg.time.sleep = real_sleep
    tg.api = real_api

check("retry_after is clamped to a sane bound",
      tg.retry_after(FakeResponse(429, {"parameters": {"retry_after": 99999}})) == 60.0)
check("a missing retry_after falls back to the default",
      tg.retry_after(FakeResponse(429, {})) == 2.0)
check("a non-numeric retry_after falls back to the default",
      tg.retry_after(FakeResponse(429, {"parameters": {"retry_after": "soon"}})) == 2.0)

# --------------------------------------------------------------------------- #
print("\n[3] update handling and offset")
# --------------------------------------------------------------------------- #
real_delete = tg.delete_message
real_send = tg.send_message
real_execute = tg.execute_command

executed = []
tg.execute_command = lambda text: executed.append(text) or "output for " + text
tg.delete_message = lambda mid: executed.append(("deleted", mid))

highest = tg.handle_updates([
    {"update_id": 10, "message": {"message_id": 1, "text": "whoami", "chat": {"id": 111}}},
    {"update_id": 12, "message": {"message_id": 2, "text": "id", "chat": {"id": 111}}},
])
check("highest update id is returned for the offset", highest == 12, repr(highest))
check("both authorized commands ran", executed.count("whoami") == 1 and executed.count("id") == 1,
      str(executed))
check("handled messages are deleted", ("deleted", 1) in executed and ("deleted", 2) in executed,
      str(executed))

executed.clear()
tg.handle_updates([
    {"update_id": 20, "message": {"message_id": 3, "text": "evil", "chat": {"id": 222}}},
])
check("unauthorized text never reaches execution", "evil" not in executed, str(executed))
check("unauthorized message is not deleted", ("deleted", 3) not in executed, str(executed))

executed.clear()
highest = tg.handle_updates([
    {"update_id": 30},
    {"update_id": 31, "message": {"message_id": 4, "chat": {"id": 111}}},
])
check("updates without text are skipped safely", highest == 31 and executed == [],
      "%r %r" % (highest, executed))

executed.clear()
highest = tg.handle_updates([
    {"update_id": 40, "edited_message": {"message_id": 5, "text": "dir", "chat": {"id": 111}}},
])
check("edited messages are handled", highest == 40 and "dir" in executed, str(executed))

check("an empty batch returns no offset", tg.handle_updates([]) is None)

# A command that raises must be reported, not crash the channel.
def explode(_text):
    raise RuntimeError("boom")

saved_exec = tg.execute_command
tg.execute_command = explode
sent_after_error = []
tg.send_message = lambda text: sent_after_error.append(text)
try:
    tg.handle_updates([{"update_id": 50, "message": {"message_id": 6, "text": "x",
                                                    "chat": {"id": 111}}}])
finally:
    tg.execute_command = saved_exec
check("a failing command is reported instead of crashing",
      any("boom" in str(text) for text in sent_after_error), str(sent_after_error))

# The stubs above must not leak into later sections, or those tests silently
# assert against a lambda instead of the real function.
tg.execute_command = real_execute
tg.delete_message = real_delete
tg.send_message = real_send

# --------------------------------------------------------------------------- #
print("\n[4] malformed API responses")
# --------------------------------------------------------------------------- #
tg.api = FakeAPI()
tg.api.responses = [FakeResponse(500, {"ok": False})]
check("non-200 poll returns an empty batch", tg.get_updates(None) == [])

tg.api = FakeAPI()
tg.api.responses = [FakeResponse(200, None, raise_json=True)]
check("invalid JSON returns an empty batch", tg.get_updates(None) == [])

tg.api = FakeAPI()
tg.api.responses = [FakeResponse(200, {"ok": True})]  # no "result" key
check("a response without result returns an empty batch", tg.get_updates(None) == [])


def raise_request(*_args, **_kwargs):
    raise tg.requests.RequestException("network down")


saved_api = tg.api
tg.api = raise_request
check("a network error returns an empty batch", tg.get_updates(None) == [])
tg.api = saved_api

fake = FakeAPI()
tg.api = fake
fake.responses = [FakeResponse(400, {"ok": False})]
tg.delete_message(99)
check("delete failure is reported", fake.methods() == ["deleteMessage"], str(fake.calls))

# "message to delete not found" is a normal race, not a channel failure; it was
# being printed on every message and looked like a broken bot.
import contextlib
import io

for description in ("Bad Request: message to delete not found",
                    "Bad Request: message can't be deleted"):
    fake = FakeAPI()
    tg.api = fake
    fake.responses = [FakeResponse(400, {"ok": False, "description": description})]
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        tg.delete_message(7)
    if "not found" in description:
        check("'message not found' is silent", buffer.getvalue() == "", buffer.getvalue())
    else:
        check("a real delete refusal is still reported", buffer.getvalue() != "",
              buffer.getvalue())

fake = FakeAPI()
tg.api = fake
fake.responses = [FakeResponse(200, {"ok": True})]
tg.delete_message(8)
check("a successful delete is silent", fake.methods() == ["deleteMessage"])

# --------------------------------------------------------------------------- #
print("\n[5] document upload guards")
# --------------------------------------------------------------------------- #
check("missing file is reported", "cannot read" in tg.send_document("no-such-file.bin"))
big = os.path.join(REPO, ".telegram-oversize-test.bin")
try:
    with open(big, "wb") as handle:
        handle.truncate(60 * 1024 * 1024)  # sparse, no real disk use
    message = tg.send_document(big)
    check("file over the bot limit is refused", message and "limit" in message, str(message))
finally:
    try:
        os.unlink(big)
    except OSError:
        pass

# --------------------------------------------------------------------------- #
print("\n[6] command router")
# --------------------------------------------------------------------------- #
real_run = tg.run_command
tg.run_command = lambda line, timeout=None: ("ran: " + line, 0, False)
check("help returns the menu", "HELP MENU" in tg.execute_command("help"))

# Telegram clients capitalize the first letter of every message. Matching verbs
# case-sensitively meant a phone user's "Info" fell through to the shell as a
# literal command and the whole channel looked broken.
check("capitalized help returns the menu", "HELP MENU" in tg.execute_command("Help"))
check("capitalized info describes the host", "Hostname:" in tg.execute_command("Info"))
check("uppercase info works too", "Hostname:" in tg.execute_command("INFO"))
check("capitalized shell commands still run", tg.execute_command("Chkdsk") == "ran: Chkdsk")
check("capitalized get is routed, not shelled",
      "only http(s)" in tg.execute_command("Get file:///etc/passwd"))
check("capitalized download prints usage",
      "usage" in tg.execute_command("Download"))

# Normalizing the keyword must not lowercase the argument: paths are
# case-sensitive on Linux and macOS, so the original text has to reach the shell.
forwarded = []
tg.run_command = lambda line, timeout=None: (forwarded.append(line) or "ok", 0, False)
tg.execute_command("SomeCommand /Flag=CamelCase")
check("the shell command keeps its original case",
      forwarded == ["SomeCommand /Flag=CamelCase"], str(forwarded))
tg.execute_command("Info")
check("a routed verb is not sent to the shell", forwarded == ["SomeCommand /Flag=CamelCase"],
      str(forwarded))

# Bare `cd` reports the directory without changing it.
check("bare cd reports the directory", os.getcwd() in tg.execute_command("cd"))

# Put the recording stub back: the one above returns "ok", which is wrong for
# the routing assertions below.
tg.run_command = lambda line, timeout=None: ("ran: " + line, 0, False)
check("info describes the host", "Hostname:" in tg.execute_command("info"))
check("unknown verbs go to the shell", tg.execute_command("whoami") == "ran: whoami",
      repr(tg.execute_command("whoami")))
check("empty input is a no-op", tg.execute_command("   ") == "")
check("get refuses non-http schemes", "only http(s)" in tg.execute_command("get file:///etc/passwd"))
check("download without a path prints usage",
      "usage" in tg.execute_command("download"))

tg.api = real_api
tg.run_command = real_run
check("routing is restored to the real shell runner", tg.run_command is real_run)

# --------------------------------------------------------------------------- #
print("\n[7] slow commands are announced")
# --------------------------------------------------------------------------- #
# A long command blocks the single execution slot, and before this the chat saw
# nothing at all while it ran - indistinguishable from a dead bot.
import time as _time

announced = []
real_send_message = tg.send_message
real_threshold = tg.SLOW_COMMAND_AFTER
tg.send_message = lambda text: announced.append(text)
tg.SLOW_COMMAND_AFTER = 0.05

def slow(_text):
    _time.sleep(0.4)
    return "slow done"

saved = tg.execute_command
tg.execute_command = slow
try:
    result = tg.run_with_progress("longtask")
finally:
    tg.execute_command = saved
    tg.SLOW_COMMAND_AFTER = real_threshold
    tg.send_message = real_send_message

check("a slow command is acknowledged", any("running:" in str(a) for a in announced),
      str(announced))
check("the acknowledgement names the command", any("longtask" in str(a) for a in announced),
      str(announced))
check("the slow result is still returned", result == "slow done", repr(result))

announced.clear()
tg.send_message = lambda text: announced.append(text)
tg.SLOW_COMMAND_AFTER = 5.0
tg.execute_command = lambda _text: "fast"
try:
    result = tg.run_with_progress("quick")
finally:
    tg.SLOW_COMMAND_AFTER = real_threshold
    tg.send_message = real_send_message
    tg.execute_command = real_execute
check("a fast command is not announced", announced == [], str(announced))
check("the fast result is returned", result == "fast", repr(result))

failing_result = {}
saved = tg.execute_command

def boom(_text):
    raise RuntimeError("kaboom")

tg.execute_command = boom
try:
    failing_result["text"] = tg.run_with_progress("x")
finally:
    tg.execute_command = saved
check("a raising command is reported, not propagated",
      "kaboom" in failing_result.get("text", ""), repr(failing_result))

# --------------------------------------------------------------------------- #
print("\n[8] swiss-army command set")
# --------------------------------------------------------------------------- #
import tempfile
import types

calls = []
canned = {}


def fake_run(line, timeout=None):
    calls.append(line)
    for prefix, output in canned.items():
        if line.lower().startswith(prefix):
            return (output, 0, False)
    return ("ran: " + line, 0, False)


real_runner = tg.run_command
real_document = tg.send_document
tg.run_command = fake_run

# Every verb the help menu advertises has to exist in the router, otherwise the
# menu is documentation for features that are not there.
advertised = ("info", "ps", "kill", "net", "users", "drives", "services",
              "tasks", "env", "ls", "find", "zip", "download", "cd",
              "screenshot", "record", "clip", "msg", "run", "open", "lock",
              "wifi", "persist", "privesc", "get", "location", "help")
missing = [verb for verb in advertised if verb not in tg.HELP_TEXT]
check("help documents every advertised command", not missing, str(missing))

canned["tasklist"] = (
    '"chrome.exe","111","Console","1","120,000 K"\r\n'
    '"idle.exe","222","Services","0","4,000 K"\r\n'
)
if os.name == "nt":
    listing = tg.execute_command("ps")
    check("ps sorts by memory", listing.index("chrome.exe") < listing.index("idle.exe"), listing)
    check("ps shows ids", "111" in listing and "222" in listing, listing)

calls.clear()
tg.execute_command("kill 4242")
expected = "taskkill /F /PID 4242" if os.name == "nt" else "kill -9 4242"
check("kill targets the requested pid", calls and calls[-1] == expected, str(calls))

calls.clear()
refusal = tg.execute_command("kill %d" % os.getpid())
check("kill refuses the agent's own pid", "refusing" in refusal and not calls, refusal)
check("kill rejects a non-numeric pid", "numeric pid" in tg.execute_command("kill explorer.exe"))

canned["netstat"] = "  TCP 0.0.0.0:445 0.0.0.0:0 LISTENING 4\r\n"
net_text = tg.execute_command("net")
check("net shows the connection table", "445" in net_text and "rows" in net_text, net_text)
check("net user stays a shell command", tg.execute_command("net user") == "ran: net user")

canned["query user"] = " USERNAME  SESSIONNAME  ID  STATE\r\n vboxuser  console  1  Active\r\n"
if os.name == "nt":
    check("users lists sessions", "vboxuser" in tg.execute_command("users"))

check("drives reports free space", "free of" in tg.execute_command("drives"),
      tg.execute_command("drives"))

canned["sc query"] = (
    "SERVICE_NAME: Spooler\r\n"
    "DISPLAY_NAME: Print Spooler\r\n"
    "        TYPE               : 110  WIN32_OWN_PROCESS\r\n"
    "        STATE              : 4  RUNNING\r\n"
    "SERVICE_NAME: Doze\r\n"
    "DISPLAY_NAME: Doze Service\r\n"
    "        STATE              : 1  STOPPED\r\n"
)
if os.name == "nt":
    services = tg.execute_command("services")
    check("services counts only running ones", "1 running of 2" in services, services)
    check("a service filter narrows the list",
          "Spooler" in tg.execute_command("services spool")
          and "Doze" not in tg.execute_command("services spool"))

canned["schtasks"] = (
    '"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready"\r\n'
    '"\\RatagramTest","12/12/2026 09:00:00","Ready"\r\n'
)
if os.name == "nt":
    tasks = tg.execute_command("tasks")
    check("tasks lists the added entry", "RatagramTest" in tasks, tasks)
    check("tasks hides Microsoft's own entries", "ScheduledDefrag" not in tasks, tasks)

work = tempfile.mkdtemp(prefix="ratagram-tg-test-")
try:
    with open(os.path.join(work, "alpha.txt"), "w", encoding="utf-8") as handle:
        handle.write("a")
    with open(os.path.join(work, "beta.tmp"), "w", encoding="utf-8") as handle:
        handle.write("b")
    os.makedirs(os.path.join(work, "sub"), exist_ok=True)
    listing = tg.execute_command("ls %s" % work)
    check("ls lists files", "alpha.txt" in listing and "beta.tmp" in listing, listing)
    check("ls marks directories", "<DIR>" in listing, listing)
    check("find matches a glob", "beta.tmp" in tg.execute_command("find *.tmp %s" % work))
    check("find reports a miss", "no match" in tg.execute_command("find nothing-xyz %s" % work))

    uploaded = []
    tg.send_document = lambda path, caption=None: (uploaded.append(path), None)[1]
    zipped = tg.execute_command("zip %s" % work)
    check("zip uploads an archive", uploaded and uploaded[-1].endswith(".zip"), str(uploaded))
    check("zip reports what it sent", "Sent" in zipped, zipped)
    check("zip refuses a missing path",
          "not found" in tg.execute_command("zip %s" % os.path.join(work, "nope")))
finally:
    tg.send_document = real_document
    import shutil as _shutil
    _shutil.rmtree(work, ignore_errors=True)

# `open cmd` used to put a real window on the target's desktop, and closing that
# window killed the agent (0xC000013A) because the child shared the agent's
# console. It is now a hidden shell: pipes, no window, and an echoed sentinel
# that marks the end of each command's output.
tg.run_command = fake_run


def _visible_windows_of(pid):
    """Top-level windows owned by pid that are actually on screen."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    found = []

    def callback(hwnd, _lparam):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True

    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows(callback_type(callback), 0)
    return found


if os.name == "nt":
    import subprocess as _subprocess

    class _PopenSpy:
        """Forward to the real module, recording what the shell asked for.

        Python 3.14 does not keep `creationflags` on the Popen object, so the
        arguments are captured at the call instead of read back later.
        """

        def __init__(self, real):
            self._real = real
            self.seen = {}

        def __getattr__(self, name):
            return getattr(self._real, name)

        def Popen(self, *args, **kwargs):
            self.seen.update(kwargs)
            return self._real.Popen(*args, **kwargs)

    tg.cmd_close("")  # start from a known state
    spy = _PopenSpy(_subprocess)
    real_module = tg.subprocess
    tg.subprocess = spy
    try:
        opened = tg.execute_command("open cmd")
    finally:
        tg.subprocess = real_module
    shell = tg._SHELL
    check("open cmd starts a shell", shell is not None and "shell open" in opened, opened)
    check("the shell is a live process", shell is not None and shell.alive(), "")
    check("open cmd reports the pid", shell is not None and str(shell.pid) in opened, opened)
    check("the shell says it has no window", "no window" in opened, opened)
    check("the shell is created without a console window",
          spy.seen.get("creationflags") == tg.CREATE_NO_WINDOW,
          str(spy.seen.get("creationflags")))
    check("the shell gets explicit pipes",
          {"stdin", "stdout"} <= set(spy.seen), str(sorted(spy.seen)))
    check("nothing of it appears on the desktop",
          shell is not None and _visible_windows_of(shell.pid) == [],
          str(_visible_windows_of(shell.pid)) if shell else "no shell")

    # A bare message goes into the shell and state persists between messages,
    # which is the whole reason to have one instead of one-off `run`.
    first = tg.execute_command("echo shelltest")
    check("a bare command runs inside the shell", first == "shelltest", first)
    tg.execute_command("set RATAGRAM_SHELL_MARK=kept")
    carried = tg.execute_command("echo %RATAGRAM_SHELL_MARK%")
    check("variables persist between messages", carried == "kept", carried)
    one_off = tg.execute_command("run echo hi")
    check("run stays one-off while the shell is open", one_off == "ran: echo hi", one_off)
    second = tg.execute_command("open cmd")
    check("open cmd refuses a second shell", "already open" in second, second)

    closed = tg.execute_command("close cmd")
    check("close cmd ends the shell", "closed" in closed and tg._SHELL is None, closed)
    check("the shell process is gone", shell is not None and not shell.alive(), "")
    gone = tg.execute_command("close")
    check("close with nothing open says so", "nothing to close" in gone, gone)

    # `exit` typed into the window is what used to take the agent down; as a chat
    # message it just closes the shell.
    tg.execute_command("open cmd")
    ended = tg.execute_command("exit")
    check("exit closes the shell", "closed" in ended and tg._SHELL is None, ended)
    survivor = tg.execute_command("echo still here")
    check("the agent survives exit", survivor == "ran: echo still here", survivor)

# `record` has to return a real, seekable mp4. The old Pillow fallback wrote an
# animated GIF: palette-limited, 5 fps, and impossible to scrub - which is
# exactly what the operator complained about. There is no GIF path left.
try:
    import io as _io
    import tempfile

    from PIL import Image

except ImportError:
    Image = None


if Image is not None:
    import ratagram_mp4 as _mp4

    def build_frames(count=3, size=(64, 48)):
        built = []
        for index in range(count):
            image = Image.new("RGB", size, (index * 40 % 255, 30, 90))
            buffer = _io.BytesIO()
            image.save(buffer, format="JPEG", quality=70)
            built.append((buffer.getvalue(), 1000.0 + index * 0.1, size))
        return built

    frames = build_frames()
    workdir = tempfile.mkdtemp(prefix="ratagram-mp4-")
    try:
        out = os.path.join(workdir, "out.mp4")
        duration = _mp4.write_mjpeg_mp4(out, tg._as_samples(frames), 64, 48)
        raw = open(out, "rb").read()
        check("the writer produces an mp4", raw[4:8] == b"ftyp", raw[:16])
        check("the mp4 has a sample table", b"stsz" in raw and b"stts" in raw, "")
        check("the mp4 carries every frame", raw.count(b"\xff\xd8\xff") >= 3, "")
        check("the duration follows the capture timestamps", 150 <= duration <= 400, duration)
    finally:
        import shutil as _shutil

        _shutil.rmtree(workdir, ignore_errors=True)

    uploads = []
    real_video = tg.send_video
    real_find = tg._find_ffmpeg
    real_capture = tg._capture_frames
    real_runner = tg.run_command
    try:
        tg.send_video = lambda path, caption=None: (
            uploads.append((path, caption)), None
        )[1]

        tg._find_ffmpeg = lambda: None
        tg._capture_frames = lambda seconds, fps: frames
        reply = tg.execute_command("record 1 2")
        check("record sends an mp4", bool(uploads) and uploads[-1][0].endswith(".mp4"), str(uploads))
        check("record names the built-in encoder", "mjpeg" in reply, reply)
        check("record never produces a gif",
              not [path for path, _c in uploads if path.endswith(".gif")], str(uploads))
        check("record captions the result",
              uploads and "2fps" in (uploads[-1][1] or ""), str(uploads[-1:]))

        produced = []

        def ffmpeg_runner(line, timeout=None):
            produced.append(line)
            target = line.rsplit('"', 2)[-2]
            with open(target, "wb") as handle:
                handle.write(b"fake-h264")
            return ("", 0, False)

        tg._find_ffmpeg = lambda: r"C:\ffmpeg\ffmpeg.exe"
        tg.run_command = ffmpeg_runner
        uploads.clear()
        reply = tg.execute_command("record 1 2")
        check("record prefers ffmpeg for h264",
              produced and "-c:v libx264" in produced[-1] and "+faststart" in produced[-1],
              produced[-1:])
        check("record asks for a web-friendly profile",
              produced and "yuv420p" in produced[-1], produced[-1:])
        # Baseline/CAVLC and frequent keyframes are what phone galleries and
        # hardware decoders accept; mjpeg-in-mp4 was played as black there.
        check("record uses the baseline profile",
              produced and "-profile:v baseline" in produced[-1], produced[-1:])
        check("record places keyframes for scrubbing",
              produced and " -g " in produced[-1], produced[-1:])
        # A pinned level that the frame overflows produces a stream some
        # hardware decoders refuse, while software players accept it silently.
        check("record does not pin a level the frame may overflow",
              produced and "-level" not in produced[-1], produced[-1:])
        check("record names the h264 encoder", "h264" in reply, reply)
        check("an h264 recording carries no gallery warning", "black" not in reply, reply)
        check("the h264 fallback caption is clean",
              "mjpeg" not in (uploads[-1][1] if uploads else "mjpeg"), str(uploads[-1:]))
    finally:
        tg.send_video = real_video
        tg._find_ffmpeg = real_find
        tg._capture_frames = real_capture
        tg.run_command = real_runner

    tg.cmd_close("")

tg.run_command = fake_run

check("record explains its arguments", "usage" in tg.execute_command("record soon"))
check("msg needs text", "usage" in tg.execute_command("msg"))
check("open needs a target", "usage" in tg.execute_command("open"))
check("run needs a command", "usage" in tg.execute_command("run"))
check("run executes the rest verbatim", tg.execute_command("run echo hi") == "ran: echo hi")

# The channel's own bot token sits in the environment it inherits.
os.environ["RATAGRAM_TEST_SECRET_TOKEN"] = "super-secret-value"
try:
    env = tg.execute_command("env")
    check("env lists variables", "PATH=" in env, env[:200])
    check("env redacts secrets", "RATAGRAM_TEST_SECRET_TOKEN=<redacted>" in env, env[:400])
    check("env does not leak the secret", "super-secret-value" not in env)
finally:
    del os.environ["RATAGRAM_TEST_SECRET_TOKEN"]

# persist <method> used to report failure after writing the entry, because
# install() returns 2-tuples and install_best() 3-tuples.
fake_persist = types.ModuleType("ratagram_persist")
fake_persist.DEFAULT_NAME = "Ratagram"
fake_persist.RUN_KEY = "Software\\Test\\Run"
fake_persist.methods = lambda: ["run_key", "schtask"]
fake_persist.install = lambda method, name="Ratagram", key_path=None: (True, "HKCU\\Test\\" + name)
fake_persist.install_best = lambda name="Ratagram", key_path=None: [
    ("run_key", True, "HKCU\\Test"),
    ("schtask", False, "denied"),
]
fake_persist.uninstall = lambda name="Ratagram", key_path=None: [("run_key", True, "registry value")]
fake_persist.format_status = lambda name="Ratagram", key_path=None: "platform: Windows\nlaunch command: x"
real_persist = sys.modules.get("ratagram_persist")
sys.modules["ratagram_persist"] = fake_persist
try:
    single = tg.execute_command("persist run_key")
    check("persist <method> reports success", "run_key: OK" in single, single)
    plain = tg.execute_command("persist")
    check("bare persist reports status instead of installing",
          "platform: Windows" in plain and "OK" not in plain, plain)
    best = tg.execute_command("persist install")
    check("persist install reports every attempt",
          "run_key: OK" in best and "schtask: failed" in best, best)
    removed = tg.execute_command("persist uninstall")
    check("persist uninstall reports results", "run_key: OK" in removed, removed)
    check("an unknown persist action prints usage",
          "usage" in tg.execute_command("persist wobble"))
finally:
    if real_persist is not None:
        sys.modules["ratagram_persist"] = real_persist
    else:
        del sys.modules["ratagram_persist"]

fake_privesc = types.ModuleType("ratagram_privesc")
fake_privesc.report = lambda: "platform : Windows\nintegrity: High"
real_privesc = sys.modules.get("ratagram_privesc")
sys.modules["ratagram_privesc"] = fake_privesc
try:
    check("privesc relays the report", "integrity: High" in tg.execute_command("privesc"))
finally:
    if real_privesc is not None:
        sys.modules["ratagram_privesc"] = real_privesc
    else:
        del sys.modules["ratagram_privesc"]

# Inbound files: the size guard and the authorization gate both have to apply
# before a single byte is fetched.
notes = []
real_sender = tg.send_message
tg.send_message = lambda text: notes.append(text)
try:
    tg.handle_document({"document": {"file_id": "f", "file_name": "big.bin",
                                      "file_size": tg.MAX_DOWNLOAD + 1}})
    check("an oversized inbound file is refused",
          any("refusing" in note for note in notes), str(notes))
    notes.clear()
    tg.handle_updates([{
        "update_id": 1,
        "message": {"chat": {"id": 999}, "message_id": 5,
                    "document": {"file_id": "f", "file_name": "x.bin", "file_size": 10}},
    }])
    check("a document from a stranger is ignored", not notes, str(notes))
finally:
    tg.send_message = real_sender

tg.run_command = real_runner
check("the shell runner is restored", tg.run_command is real_runner)

# --------------------------------------------------------------------------- #
# [8] config file: placeholders must never become live settings
# --------------------------------------------------------------------------- #
print("\n[8] config file")
cfg_dir = tempfile.mkdtemp(prefix="ratagram-cfg-")
try:
    cfg = os.path.join(cfg_dir, "ratagram.env")
    with open(cfg, "w", encoding="utf-8") as handle:
        handle.write(
            "# a comment\n"
            "\n"
            "RATAGRAM_TEST_FROM_FILE=from-file\n"
            "RATAGRAM_TEST_QUOTED=\"quoted value\"\n"
            "RATAGRAM_TG_CHAT=PASTE_CHAT_ID_HERE\n"
            "RATAGRAM_TEST_EMPTY=\n"
            "not a setting\n"
        )
    os.environ["RATAGRAM_CONFIG"] = cfg
    os.environ.pop("RATAGRAM_TEST_FROM_FILE", None)
    os.environ.pop("RATAGRAM_TEST_QUOTED", None)
    tg._CONFIG_PLACEHOLDERS.clear()
    found = tg._load_config()
    check("a config file is found and reported", found == cfg, str(found))
    check("config values reach the environment",
          os.environ.get("RATAGRAM_TEST_FROM_FILE") == "from-file",
          os.environ.get("RATAGRAM_TEST_FROM_FILE"))
    check("quoted values are unquoted",
          os.environ.get("RATAGRAM_TEST_QUOTED") == "quoted value",
          os.environ.get("RATAGRAM_TEST_QUOTED"))
    check("placeholder values are never applied",
          os.environ.get("RATAGRAM_TG_CHAT") == "111", os.environ.get("RATAGRAM_TG_CHAT"))
    check("placeholder keys are recorded for the operator",
          "RATAGRAM_TG_CHAT" in tg._CONFIG_PLACEHOLDERS, str(tg._CONFIG_PLACEHOLDERS))
    check("an empty value does not count as a placeholder",
          "RATAGRAM_TEST_EMPTY" not in tg._CONFIG_PLACEHOLDERS, str(tg._CONFIG_PLACEHOLDERS))
    check("the environment wins over the file",
          os.environ.get("RATAGRAM_TG_TOKEN") == "123456:TESTTOKEN",
          os.environ.get("RATAGRAM_TG_TOKEN"))
    check("a real token is not mistaken for a placeholder",
          not tg._is_placeholder("123456789:AAFakeTokenForTestsOnly_NotReal"), "")
    check("an unedited template value is a placeholder",
          tg._is_placeholder("PASTE_BOT_TOKEN_HERE") and tg._is_placeholder("<chat>"), "")
    check("a missing config file is not an error",
          tg._read_env_file(os.path.join(cfg_dir, "nope.env")) is None, "")
finally:
    os.environ.pop("RATAGRAM_CONFIG", None)
    os.environ.pop("RATAGRAM_TEST_FROM_FILE", None)
    os.environ.pop("RATAGRAM_TEST_QUOTED", None)
    os.environ.pop("RATAGRAM_TEST_EMPTY", None)
    shutil.rmtree(cfg_dir, ignore_errors=True)

# --------------------------------------------------------------------------- #
# [9] live transport: proves the request path works without a valid bot token
# --------------------------------------------------------------------------- #
if "--live" in sys.argv:
    print("\n[9] live transport (invalid token, expect 401)")
    real_token = tg.TOKEN
    real_api_url = tg.API
    tg.TOKEN = "000000:INVALID"
    tg.API = "https://api.telegram.org/bot%s" % tg.TOKEN
    try:
        response = tg.api("getMe")
        check("api.telegram.org is reachable", response.status_code in (401, 404),
              "HTTP %s" % response.status_code)
        payload = {}
        try:
            payload = response.json()
        except ValueError:
            pass
        check("an invalid token is rejected as 401",
              response.status_code == 401, "HTTP %s" % response.status_code)
        check("the rejection is structured JSON",
              payload.get("ok") is False and payload.get("error_code") == 401,
              json.dumps(payload)[:200])
        check("get_updates swallows the auth error instead of raising",
              tg.get_updates(None) == [])
    finally:
        tg.TOKEN = real_token
        tg.API = real_api_url

# --------------------------------------------------------------------------- #
print("\n" + "=" * 60)
passed = sum(1 for _, ok, _ in RESULTS if ok)
failed = [name for name, ok, _ in RESULTS if not ok]
print("RESULT: %d passed, %d failed" % (passed, len(failed)))
for name in failed:
    print("  FAILED: " + name)
print("=" * 60)
sys.exit(0 if not failed else 1)
