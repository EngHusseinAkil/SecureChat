"""
website.py  -  Download website for SecureChat
===============================================

A small web server (Python's http.server, one thread per visitor) that runs on
the same computer as the chat server. Friends open  http://<server-IP>:8080
in a browser and download the app:

  /                               the web page (web/index.html)
  /download/SecureChat-Windows.zip  app + "Run SecureChat.bat" (installs libraries, starts the app)
  /download/SecureChat-Android.zip  app + steps for Pydroid 3

The ZIP files are made on the fly and contain client_settings.json with the
server address the visitor used to open the page -> the app is already
pointed at the right server; they only need to create an account.

SECURITY: only the files listed below are served. The server's data
(server_data.json: accounts, encrypted messages) is never sent.

Normally started by server.py. It can also run alone:
    python website.py            (web port 8080, chat port 5555)
    python website.py 8080 5555
"""

import io
import json
import os
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(APP_DIR, "web")

APP_FILES = ["client.py", "crypto_utils.py", "protocol.py"]
PACK_FOLDERS = ["stickers", "sounds"]
REQUIREMENTS = "pycryptodome\npillow\nsounddevice\nnumpy\n"

# the ONLY files the website serves (name in URL -> file on disk, content type)
PAGES = {
    "/": ("web/index.html", "text/html; charset=utf-8"),
    "/index.html": ("web/index.html", "text/html; charset=utf-8"),
    "/scenario.png": ("scenario.png", "image/png"),
    "/shot/chat.png": ("screenshots/4_group_chat.png", "image/png"),
    "/shot/media.png": ("screenshots/5_images_and_stickers.png", "image/png"),
    "/shot/voice.png": ("screenshots/8_voice_messages.png", "image/png"),
    "/shot/stickers.png": ("screenshots/6_sticker_picker.png", "image/png"),
    "/shot/signup.png": ("screenshots/1_create_account.png", "image/png"),
}

WINDOWS_BAT = r"""@echo off
title SecureChat
cd /d "%~dp0"
echo ============================================
echo    SecureChat - end-to-end encrypted chat
echo ============================================
echo.

set PY=
py -3 -c "import sys" >nul 2>nul && set PY=py -3
if not defined PY python -c "import sys" >nul 2>nul && set PY=python
if not defined PY goto nopython

echo Checking the libraries (the first time takes about a minute)...
%PY% -c "import Crypto" >nul 2>nul || %PY% -m pip install --disable-pip-version-check -q pycryptodome
%PY% -c "import Crypto" >nul 2>nul || goto nolibs
rem optional: images (pillow) and voice messages (sounddevice, numpy)
%PY% -c "import PIL, sounddevice, numpy" >nul 2>nul || %PY% -m pip install --disable-pip-version-check -q pillow sounddevice numpy
echo Starting SecureChat...
%PY% client.py
if errorlevel 1 pause
exit /b 0

:nolibs
echo.
echo Could not install the encryption library (pycryptodome).
echo Check your internet connection and try again.
pause
exit /b 1

:nopython
echo Python is not installed on this computer.
echo.
echo 1. The Python download page opens now.
echo 2. Download and run the installer.
echo    IMPORTANT: tick "Add python.exe to PATH" on the first screen!
echo 3. Then double-click "Run SecureChat" again.
echo.
start "" "https://www.python.org/downloads/"
pause
"""

WINDOWS_README = """SecureChat for Windows
======================

1. Double-click  "Run SecureChat.bat"
   - The first time it installs the needed libraries (about 1 minute).
   - If Python is missing, it opens python.org. Install it and tick
     "Add python.exe to PATH", then double-click the file again.
   - If Windows shows "Windows protected your PC": click "More info" -> "Run anyway".

2. Click "New here? Create an account". The server address is already filled in:
   {host} : {port}

3. Press "+ Friend" and type your friend's 6-digit ID. They accept it in "Friend requests".

If it can't connect: you must be on the same Wi-Fi as the server, or have Tailscale
running (for the internet). See the website for details.
"""

ANDROID_README = """SecureChat for Android (Pydroid 3)
==================================

1. Install "Pydroid 3 - IDE for Python 3" from the Google Play Store (free).
2. Unzip this file on the phone (e.g. with the "Files" app), into Download/SecureChat.
3. Open Pydroid 3 -> menu -> Pip -> install:  pycryptodome   then   pillow   then   pygame
   (if pycryptodome fails, install pycryptodomex instead)
4. In Pydroid 3: Open (folder icon) -> Download/SecureChat/client.py -> press the yellow Run button.
5. Create an account. The server address is already filled in:  {host} : {port}

Voice messages: the phone can listen to and save them; recording works on a laptop.
Over the internet: install the Tailscale app and sign in (see the website).
"""


def build_zip(kind, host, chat_port):
    """Make the download ZIP in memory."""
    buf = io.BytesIO()
    root = "SecureChat/"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in APP_FILES:
            z.write(os.path.join(APP_DIR, name), root + name)
        for folder in PACK_FOLDERS:
            path = os.path.join(APP_DIR, folder)
            if os.path.isdir(path):
                for f in sorted(os.listdir(path)):
                    z.write(os.path.join(path, f), f"{root}{folder}/{f}")
        z.writestr(root + "requirements.txt", REQUIREMENTS)
        z.writestr(root + "client_settings.json", json.dumps({"host": host, "port": chat_port}))
        if kind == "windows":
            z.writestr(root + "Run SecureChat.bat", WINDOWS_BAT.replace("\n", "\r\n"))
            z.writestr(root + "READ ME FIRST.txt", WINDOWS_README.format(host=host, port=chat_port))
        else:
            z.writestr(root + "READ ME FIRST.txt", ANDROID_README.format(host=host, port=chat_port))
    return buf.getvalue()


def make_handler(chat_port):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SecureChatWeb"

        def visitor_host(self):
            """The address the visitor typed to reach us = the chat server's address."""
            host = (self.headers.get("Host") or "127.0.0.1").strip()
            if host.startswith("["):                        # IPv6 [::1]:8080
                return host.split("]")[0] + "]"
            return host.rsplit(":", 1)[0] if ":" in host else host

        def send_bytes(self, data, ctype, filename=None):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            host = self.visitor_host()
            if path in ("/download/SecureChat-Windows.zip", "/download/SecureChat-Android.zip"):
                kind = "windows" if "Windows" in path else "android"
                data = build_zip(kind, host, chat_port)
                print(f"[web] {self.client_address[0]} downloaded the {kind} app", flush=True)
                return self.send_bytes(data, "application/zip", path.rsplit("/", 1)[1])
            if path in PAGES:
                file, ctype = PAGES[path]
                full = os.path.join(APP_DIR, file)
                if not os.path.exists(full):
                    return self.send_error(404)
                with open(full, "rb") as f:
                    data = f.read()
                if file.endswith(".html"):
                    data = (data.decode("utf-8").replace("{{HOST}}", host)
                            .replace("{{PORT}}", str(chat_port)).encode("utf-8"))
                return self.send_bytes(data, ctype)
            self.send_error(404, "Not found")

        def log_message(self, *_args):
            pass   # keep the server window clean (downloads are printed above)

    return Handler


def start_website(web_port=8080, chat_port=5555):
    """Start the website in a background thread. Returns the server, or None if the port is busy."""
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", web_port), make_handler(chat_port))
    except OSError:
        return None
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


if __name__ == "__main__":
    web = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    chat = int(sys.argv[2]) if len(sys.argv) > 2 else 5555
    if start_website(web, chat) is None:
        sys.exit(f"Port {web} is already in use")
    print(f"Download website: http://127.0.0.1:{web}   (chat server port {chat})  - Ctrl+C to stop")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
