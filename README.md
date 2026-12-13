# Ratagram

Telegram-controlled remote administration tool.

## Download

```
git clone https://github.com/traptech132/ratagram.git
cd ratagram
```

## Install

```
pip install -r requirements.txt
```

## Build

```
pip install pyinstaller
python build.py                        # dist/ratagram.exe
python build.py --entry telegram       # dist/ratagram-tg.exe
python build.py --ffmpeg               # also copy ffmpeg beside the exe
```

## Run

Telegram sidecar. Fill in `ratagram.env` beside the script or exe first:

```
RATAGRAM_TG_TOKEN=your-bot-token
RATAGRAM_TG_CHAT=your-chat-id
```

```
python ratagram-tg.py
```

Console server:

```
python ratagram-server.py
```

Console client:

```
python ratagram-client.py
```

Set `RATAGRAM_HOST`, `RATAGRAM_PORT`, `RATAGRAM_BIND` and `RATAGRAM_TOKEN` to point
the client at your server.
