"""Build a standalone agent executable that needs no Python on the target.

    python build.py                 # onefile, no console, dist/ratagram.exe
    python build.py --entry telegram # dist/ratagram-tg.exe, the bot sidecar
    python build.py --name x.exe    # custom output name
    python build.py --onedir        # folder build (no temp extraction)

PyInstaller bundles the interpreter and the stdlib into the binary, so the
target host needs nothing installed. Ratagram relies on this: `ratagram_persist`
detects a frozen build via `sys.frozen` and writes the executable itself into
the persistence entry instead of an interpreter path.

Note the two operational consequences of --onefile, both by design:

* The bootloader unpacks the bundle to %TEMP%\\_MEIxxxxx on every start and
  deletes it on clean exit. A killed process leaves the directory behind, which
  is a forensic artifact.
* Two processes exist: the bootloader parent and the real child. Killing the
  child (or using taskkill /T) ends both; a plain kill of the parent can leave
  the child running and holding the single-instance mutex.

Use --onedir when either of those matters more than a single-file drop.
"""
import argparse
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.abspath(__file__))
DEFAULT_NAME = "ratagram"

# Both entry points are deployable, and both are frozen the same way. The
# Telegram channel is a separate sidecar rather than a mode of the client, so it
# needs its own build.
# entry point -> (source file, default artifact basename)
ENTRIES = {
    "client": ("ratagram-client.py", "ratagram"),
    "telegram": ("ratagram-tg.py", "ratagram-tg"),
}


def _ship_ffmpeg(spec, outdir):
    """Put ffmpeg next to the artifact so `record` can produce real h264.

    It is not embedded in the exe: a separate file keeps the payload small, and
    ffmpeg can be dropped in or removed afterwards without a rebuild.
    """
    candidates = []
    if spec and spec != "auto":
        candidates.append(spec)
    else:
        candidates.append(os.environ.get("RATAGRAM_FFMPEG", ""))
        candidates.append(shutil.which("ffmpeg") or "")
        candidates.append(shutil.which("ffmpeg.exe") or "")
        candidates.append(os.path.join(REPO, "ffmpeg.exe"))
    for path in candidates:
        if path and os.path.isfile(path):
            dest = os.path.join(outdir, "ffmpeg.exe")
            payload = os.path.getsize(path)
            if os.path.exists(dest) and os.path.getsize(dest) == payload:
                print("ffmpeg already beside the payload: %s" % dest)
                return dest
            shutil.copy2(path, dest)
            print("ffmpeg copied beside the payload: %s (%.1f MB)"
                  % (dest, payload / (1024 * 1024)))
            return dest
    print("ffmpeg not found: recordings would fall back to mjpeg, which many "
          "phone galleries refuse to play")
    return None


CONFIG_TEMPLATE = """\
# Ratagram Telegram channel configuration.
#
# Fill in both values, save, then start the payload. Nothing is edited into the
# source and no token is baked into the executable.
#
# A variable already set in the environment wins over this file, so a one-off
# `set RATAGRAM_TG_TOKEN=...` for a test run is never overridden by a stale file.

RATAGRAM_TG_TOKEN=PASTE_BOT_TOKEN_HERE
RATAGRAM_TG_CHAT=PASTE_CHAT_ID_HERE

# Optional
# RATAGRAM_TG_LOG=
# RATAGRAM_RECORD_DIR=
# RATAGRAM_FFMPEG=
# RATAGRAM_SHELL_TIMEOUT=120
"""


def _ship_config(outdir):
    """Write a config template beside the artifact, unless one is already there.

    Placeholders are deliberate: a build must not carry a working token, and a
    blank file gives no hint about what belongs in it. The payload refuses to
    poll with these values still in place instead of failing as a 401 loop.
    """
    dest = os.path.join(outdir, "ratagram.env")
    if os.path.exists(dest):
        print("config kept as edited: %s" % dest)
        return dest
    with open(dest, "w", encoding="utf-8", newline="\r\n") as handle:
        handle.write(CONFIG_TEMPLATE)
    print("config written with placeholders: %s" % dest)
    return dest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the standalone agent")
    parser.add_argument("--name", default=None,
                        help="output basename (default: %s for the client, "
                        "ratagram-tg for the Telegram sidecar)" % DEFAULT_NAME)
    parser.add_argument("--entry", default="client", choices=sorted(ENTRIES),
                        help="which program to freeze (default: client)")
    parser.add_argument("--onedir", action="store_true",
                        help="produce a folder instead of a single file")
    parser.add_argument("--console", action="store_true",
                        help="keep a console window (debugging only)")
    parser.add_argument("--icon", default=None, help="optional .ico path")
    parser.add_argument(
        "--ffmpeg",
        nargs="?",
        const="auto",
        default=None,
        help="copy ffmpeg beside the payload so `record` can encode h264 "
        "(default path: the one on PATH)",
    )
    args = parser.parse_args()

    source, default_name = ENTRIES[args.entry]
    if not args.name:
        args.name = default_name
    entry = os.path.join(REPO, source)
    if not os.path.exists(entry):
        print("entry point missing: %s" % entry)
        return 1

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is not installed: pip install pyinstaller")
        return 1

    dist = os.path.join(REPO, "dist")
    work = os.path.join(REPO, "build", "build-%s" % args.name)
    for path in (work,):
        shutil.rmtree(path, ignore_errors=True)

    command = [
        sys.executable, "-m", "PyInstaller",
        "--onedir" if args.onedir else "--onefile",
        "--console" if args.console else "--noconsole",
        "--name", args.name,
        "--distpath", dist,
        "--workpath", work,
        "--specpath", work,
        # Ratagram imports its own modules by name; keep the repo on the path so a
        # frozen build and a source run resolve the same files.
        "--paths", REPO,
        "--noconfirm",
        entry,
    ]
    if args.icon:
        command[2:2] = ["--icon", args.icon]

    print(" ".join(command))
    result = subprocess.run(command, cwd=REPO)
    if result.returncode != 0:
        print("build failed with %d" % result.returncode)
        return result.returncode

    artifact = os.path.join(dist, args.name + ".exe")
    if os.name != "nt":
        artifact = os.path.join(dist, args.name)
    if os.path.isdir(os.path.join(dist, args.name)):
        artifact = os.path.join(dist, args.name, args.name + ".exe")
    if os.path.exists(artifact):
        print("\nbuilt: %s (%.1f MB)"
              % (artifact, os.path.getsize(artifact) / (1024 * 1024)))
        if not args.console:
            print("console suppressed: run with --console to see tracebacks")
        if args.entry == "telegram":
            _ship_config(os.path.dirname(artifact))
        if args.ffmpeg:
            _ship_ffmpeg(args.ffmpeg, os.path.dirname(artifact))
        return 0
    print("build reported success but no artifact was found")
    return 1


if __name__ == "__main__":
    sys.exit(main())
