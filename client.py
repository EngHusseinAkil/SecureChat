"""
client.py  -  SecureChat client with a graphical window (Tkinter)
==================================================================
Runs on desktop computers: Windows (and also Linux / macOS).

Create account:
  1. The password is turned into two keys with PBKDF2-SHA256 (on THIS device):
       auth_key -> sent to the server to prove who you are
       enc_key  -> never sent; AES-256 key that encrypts our RSA private key
  2. A new RSA-1024 key pair is generated
  3. Diffie-Hellman handshake -> every packet to/from the server is AES-256 encrypted
  4. Send: username, auth_key, RSA public key, AES-encrypted RSA private key

Sign in (from any device):
  same steps, the server sends back our encrypted private key + our message
  history (still end-to-end encrypted), and we decrypt them here.

Sending a message (end-to-end encryption, hybrid RSA + AES + SHA-256):
  - a random AES-128 key encrypts the text
  - the AES key is encrypted with the RSA PUBLIC key of every member
    (and our own, so we can read our sent messages on another device)
  - SHA-256 of the ENCRYPTED message (+ sender and chat) is signed with our RSA PRIVATE key
  - signatures are checked with the contact key saved on this computer (keybook.py)
  -> the server only stores and forwards ciphertext.

Threads: the window runs in the main thread (Tkinter is NOT thread-safe);
background threads do the network work and pass results through a queue.
"""

import base64
import io
import json
import math
import os
import queue
import socket
import sys
import threading
import wave
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog

import crypto_utils as cu
import protocol
from keybook import KeyBook

try:  # Pillow: shrinks photos before sending and shows JPEG images (optional but recommended)
    from PIL import Image, ImageOps, ImageTk
except ImportError:
    Image = None

try:  # microphone recording + playback (optional): pip install sounddevice numpy
    import numpy
    import sounddevice
except Exception:          # not installed, or no audio system
    sounddevice = None

APP_DIR = os.path.dirname(os.path.abspath(__file__))
SETTINGS_FILE = os.path.join(APP_DIR, "client_settings.json")
KEYS_FILE = os.path.join(APP_DIR, "known_keys.json")   # contacts' public keys, see keybook.py
STICKER_DIR = os.path.join(APP_DIR, "stickers")
SOUND_DIR = os.path.join(APP_DIR, "sounds")
MAX_IMAGE_BYTES = 3 * 1024 * 1024      # after compression
VOICE_RATE = 16000                     # 16 kHz mono 16-bit = 32 KB per second
MAX_VOICE_SECONDS = 60


# ---------------------------------------------------------------------------
# Message content
# ---------------------------------------------------------------------------
# What we encrypt is a small JSON text, so text, images and stickers are all
# protected the SAME way (AES + RSA + SHA-256 signature):
#   {"t": "text",    "text": "hello"}
#   {"t": "image",   "name": "photo.jpg", "fmt": "jpeg", "size": 123456, "data": "<Base64 bytes>"}
#   {"t": "sticker", "id": "04_love"}      (the picture comes from the stickers folder)
#   {"t": "voice",   "dur": 4.2, "data": "<Base64 WAV recording>"}
#   {"t": "sound",   "id": "02_tada"}      (voice sticker from the sounds folder)

CONTENT_TYPES = ("text", "image", "sticker", "voice", "sound")


def pack_content(content: dict) -> str:
    return json.dumps(content, separators=(",", ":"))


def unpack_content(plain: str) -> dict:
    try:
        content = json.loads(plain)
    except ValueError:
        content = None
    if isinstance(content, dict) and content.get("t") in CONTENT_TYPES:
        return content
    return {"t": "text", "text": plain}


def pack_names(folder, ext):
    if not os.path.isdir(folder):
        return []
    return sorted(f[:-len(ext)] for f in os.listdir(folder) if f.lower().endswith(ext))


def sticker_names():
    return pack_names(STICKER_DIR, ".png")


def sound_names():
    return [n for n in pack_names(SOUND_DIR, ".wav") if os.path.exists(os.path.join(SOUND_DIR, n + ".png"))]


def safe_name(name):
    """Names of stickers come from other users: allow only letters, digits and _ (no paths)."""
    return isinstance(name, str) and name != "" and all(c.isalnum() or c == "_" for c in name)


# ---------------------------------------------------------------------------
# Sound: recording (microphone) and playing WAV audio
# ---------------------------------------------------------------------------

def pcm_to_wav(pcm: bytes, rate=VOICE_RATE) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return buf.getvalue()


def wav_duration(data: bytes) -> float:
    try:
        with wave.open(io.BytesIO(data)) as w:
            return w.getnframes() / float(w.getframerate())
    except (wave.Error, EOFError, ZeroDivisionError):
        return 0.0


NOT_A_MICROPHONE = ("stereo mix", "loopback", "what u hear", "wave out", "mix (")


def pick_microphone():
    """Choose a REAL microphone. Some PCs have 'Stereo Mix' as the default recording
    device - it records what the PC plays, not your voice - so we skip it."""
    devices = sounddevice.query_devices()

    def usable(i):
        d = devices[i]
        return d["max_input_channels"] > 0 and not any(w in d["name"].lower() for w in NOT_A_MICROPHONE)

    def is_mic(i):
        return "microphone" in devices[i]["name"].lower()

    default = sounddevice.default.device[0]
    if default is not None and default >= 0 and usable(default):
        return default, devices[default]["name"]
    # the default is not a real microphone -> the "Sound Mapper" (= the default) is no good either
    first_api = devices[default]["hostapi"] if default is not None and default >= 0 else 0
    candidates = [i for i in range(len(devices)) if usable(i) and "sound mapper" not in devices[i]["name"].lower()]
    for i in candidates:                       # a microphone on the same audio system as the default
        if devices[i]["hostapi"] == first_api and is_mic(i):
            return i, devices[i]["name"]
    for i in candidates:
        if is_mic(i):
            return i, devices[i]["name"]
    if candidates:
        return candidates[0], devices[candidates[0]]["name"]
    raise RuntimeError("No microphone was found on this device")


class VoiceRecorder:
    """Records the microphone in a background audio thread (sounddevice)."""

    def __init__(self):
        self.chunks = []
        self.device, self.device_name = pick_microphone()
        self.stream = sounddevice.InputStream(device=self.device, samplerate=VOICE_RATE, channels=1,
                                              dtype="int16", callback=self._callback)
        self.stream.start()

    def _callback(self, indata, _frames, _time, _status):
        self.chunks.append(bytes(indata))

    def seconds(self):
        return sum(len(c) for c in self.chunks) / (2 * VOICE_RATE)

    def stop(self) -> bytes:
        self.stream.stop()
        self.stream.close()
        return pcm_to_wav(b"".join(self.chunks))


def play_wav(data: bytes) -> bool:
    """Play WAV bytes without blocking. Returns False if this computer cannot play sound."""
    stop_sound()
    if sounddevice is not None:
        try:
            with wave.open(io.BytesIO(data)) as w:
                rate, channels = w.getframerate(), w.getnchannels()
                samples = numpy.frombuffer(w.readframes(w.getnframes()), dtype=numpy.int16)
            sounddevice.play(samples.reshape(-1, channels), rate)
            return True
        except Exception:
            pass
    if sys.platform == "win32":
        try:
            import tempfile
            import winsound
            path = os.path.join(tempfile.gettempdir(), "securechat_play.wav")
            with open(path, "wb") as f:
                f.write(data)
            winsound.PlaySound(path, winsound.SND_FILENAME | winsound.SND_ASYNC)
            return True
        except Exception:
            pass
    return False


def stop_sound():
    if sounddevice is not None:
        try:
            sounddevice.stop()
        except Exception:
            pass
    if sys.platform == "win32":
        try:
            import winsound
            winsound.PlaySound(None, winsound.SND_PURGE)
        except Exception:
            pass


def prepare_image(path):
    """Read an image file and make it small enough to send. Returns (bytes, format)."""
    with open(path, "rb") as f:
        raw = f.read(25 * 1024 * 1024 + 1)
    if len(raw) > 25 * 1024 * 1024:
        raise ValueError("This file is too big (max 25 MB).")
    if Image is not None:
        try:
            im = Image.open(io.BytesIO(raw))
            im = ImageOps.exif_transpose(im)   # camera photos: keep the right rotation
            im.load()
        except Exception:
            raise ValueError("This file is not an image.")
        im.thumbnail((1280, 1280))            # max 1280 px -> much smaller file
        buf = io.BytesIO()
        if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
            im.convert("RGBA").save(buf, "PNG", optimize=True)
            fmt = "png"
        else:
            im.convert("RGB").save(buf, "JPEG", quality=80, optimize=True)
            fmt = "jpeg"
        data = buf.getvalue()
    else:
        if raw[:8] == b"\x89PNG\r\n\x1a\n":
            fmt = "png"
        elif raw[:6] in (b"GIF87a", b"GIF89a"):
            fmt = "gif"
        else:
            raise ValueError("Without the Pillow library only PNG and GIF images can be sent.\n"
                             "Install it with:  pip install pillow")
        data = raw
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError("The image is too big (max 3 MB).")
    return data, fmt

# ---- colours / fonts ----
BG_DARK = "#1e293b"
BG_SIDEBAR = "#f8fafc"
BG_CHAT = "#e2e8f0"
ACCENT = "#0ea5e9"
ACCENT_DARK = "#0284c7"
GREEN = "#16a34a"
RED = "#dc2626"
MY_BUBBLE = "#d1fae5"
THEIR_BUBBLE = "#ffffff"
TEXT_GREY = "#64748b"
FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_SMALL = ("Segoe UI", 8)
FONT_TITLE = ("Segoe UI", 20, "bold")
FONT_MONO = ("Consolas", 8)


def short(value, size=48):
    value = str(value)
    return value if len(value) <= size else value[:size] + "..."


def button(parent, text, command, bg=ACCENT, fg="white", **kw):
    return tk.Button(parent, text=text, command=command, bg=bg, fg=fg, font=kw.pop("font", FONT_BOLD),
                     activebackground=ACCENT_DARK if bg == ACCENT else bg, activeforeground=fg,
                     relief="flat", cursor="hand2", padx=kw.pop("padx", 10), pady=kw.pop("pady", 3), **kw)


def two_lines(fingerprint):
    return fingerprint[:19] + "\n" + fingerprint[20:]


def load_settings():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_settings(settings):
    try:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings, f)
    except OSError:
        pass


class SecureChatApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SecureChat")
        # window size: 960x640, but never bigger than the screen
        width = min(960, self.root.winfo_screenwidth() - 40)
        height = min(640, self.root.winfo_screenheight() - 100)
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(600, 400)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.settings = load_settings()
        self.events = queue.Queue()   # messages from background threads -> window
        self.session = 0              # increases at every sign-in (ignore events of old sessions)
        self.screen = None
        self.channel = None
        self.connected = False
        self.show_details = tk.BooleanVar(value=False)
        self.requests_win = None

        self.show_login()
        self.root.after(100, self.process_events)

    # ======================================================================
    # Sign in / Create account screen
    # ======================================================================
    def new_screen(self, bg):
        if self.screen is not None:
            self.screen.destroy()
        self.screen = tk.Frame(self.root, bg=bg)
        self.screen.pack(fill="both", expand=True)
        return self.screen

    def stop_recording_quietly(self):
        recorder, self.recorder = getattr(self, "recorder", None), None
        if recorder is not None:
            try:
                recorder.stop()
            except Exception:
                pass

    def show_login(self, mode="signin", message=""):
        self.stop_recording_quietly()
        stop_sound()
        self.mode = mode
        screen = self.new_screen(BG_DARK)
        self.root.title("SecureChat")

        box = tk.Frame(screen, bg="white", padx=36, pady=24)
        box.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(box, text="SecureChat", font=FONT_TITLE, fg=BG_DARK, bg="white").grid(
            row=0, column=0, columnspan=2)
        tk.Label(box, text="Create account" if mode == "signup" else "Sign in",
                 font=("Segoe UI", 12, "bold"), fg=ACCENT_DARK, bg="white").grid(row=1, column=0, columnspan=2)
        tk.Label(box, text="End-to-end encrypted  |  RSA - AES - SHA-256 - Diffie-Hellman",
                 font=FONT_SMALL, fg=TEXT_GREY, bg="white").grid(row=2, column=0, columnspan=2, pady=(0, 14))

        default_host = sys.argv[1] if len(sys.argv) > 1 else self.settings.get("host", "127.0.0.1")
        self.host_var = tk.StringVar(value=default_host)
        self.port_var = tk.StringVar(value=str(self.settings.get("port", 5555)))
        self.user_var = tk.StringVar(value=self.settings.get("username", "") if mode == "signin" else "")
        self.pass_var = tk.StringVar()
        self.pass2_var = tk.StringVar()

        fields = [("Server IP", self.host_var, ""), ("Port", self.port_var, ""),
                  ("Username", self.user_var, ""), ("Password", self.pass_var, "*")]
        if mode == "signup":
            fields.append(("Confirm password", self.pass2_var, "*"))
        entries = []
        for i, (label, var, show) in enumerate(fields, start=3):
            tk.Label(box, text=label, font=FONT, bg="white", anchor="w").grid(row=i, column=0, sticky="w", pady=4)
            e = tk.Entry(box, textvariable=var, font=FONT, width=24, show=show, relief="solid", bd=1)
            e.grid(row=i, column=1, pady=4, ipady=3, padx=(10, 0))
            e.bind("<Return>", lambda _e: self.start_auth())
            entries.append(e)
        (entries[3] if self.user_var.get() else entries[2]).focus_set()

        row = 3 + len(fields)
        self.auth_btn = button(box, "Create account" if mode == "signup" else "Sign in", self.start_auth)
        self.auth_btn.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(14, 4), ipady=3)

        switch_text = "Already have an account? Sign in" if mode == "signup" \
            else "New here? Create an account"
        link = tk.Label(box, text=switch_text, font=("Segoe UI", 9, "underline"), fg=ACCENT_DARK,
                        bg="white", cursor="hand2")
        link.grid(row=row + 1, column=0, columnspan=2, pady=2)
        link.bind("<Button-1>", lambda _e: self.show_login("signin" if mode == "signup" else "signup"))

        hint = message or ("Your password never leaves this device - only a hash of it is sent"
                           if mode == "signup" else "Use the same account on any of your computers")
        self.login_status = tk.Label(box, text=hint, font=FONT_SMALL, bg="white", wraplength=330,
                                     fg=RED if message else TEXT_GREY)
        self.login_status.grid(row=row + 2, column=0, columnspan=2, pady=(4, 0))

    def start_auth(self):
        if str(self.auth_btn["state"]) == "disabled":
            return
        host = self.host_var.get().strip()
        username = self.user_var.get().strip().lower()
        password = self.pass_var.get()
        try:
            port = int(self.port_var.get())
        except ValueError:
            return self.login_error("Port must be a number")
        if not host or not username or not password:
            return self.login_error("Please fill in all the fields")
        if self.mode == "signup":
            if not (3 <= len(username) <= 20 and username.isascii()
                    and all(c.isalnum() or c == "_" for c in username)):
                return self.login_error("Username: 3-20 English letters, digits or _ (no spaces)")
            if len(password) < 4:
                return self.login_error("Password: at least 4 characters")
            if password != self.pass2_var.get():
                return self.login_error("The two passwords are not the same")

        self.settings.update(host=host, port=port, username=username)
        save_settings(self.settings)
        self.auth_btn.config(state="disabled", text="Please wait...")
        self.login_status.config(text="Deriving keys from the password (PBKDF2-SHA256)...", fg=TEXT_GREY)
        threading.Thread(target=self.auth_worker, args=(self.mode, host, port, username, password),
                         daemon=True).start()

    def login_error(self, text):
        self.login_status.config(text=text, fg=RED)

    def auth_worker(self, mode, host, port, username, password):
        """Runs in a background thread so the window does not freeze."""
        sock = None
        try:
            auth_key, enc_key = cu.derive_password_keys(username, password)
            if mode == "signup":
                self.events.put(("status", "Generating your RSA-1024 key pair..."))
                private_key, public_key = cu.generate_rsa_keys()
                request = {"type": "signup", "username": username, "auth": auth_key,
                           "pubkey": list(public_key),
                           "enc_private": cu.encrypt_private_key(private_key, enc_key)}
            else:
                request = {"type": "login", "username": username, "auth": auth_key}

            self.events.put(("status", "Connecting + Diffie-Hellman key exchange..."))
            sock = socket.create_connection((host, port), timeout=10)
            channel = protocol.client_handshake(sock)
            sock.settimeout(None)
            channel.send(request)
            reply = channel.recv()
            if reply is None:
                raise ConnectionError("the server closed the connection")
            if reply.get("type") == "error":
                channel.close()
                self.events.put(("login_failed", reply.get("text", "Failed")))
                return
            if mode == "signin":
                # decrypt our RSA private key with the key made from the password
                private_key = cu.decrypt_private_key(reply["enc_private"], enc_key)
                # our public key comes from our own private key, not from the server
                public_key = (cu.RSA_E, private_key[1])
                if tuple(reply["pubkey"]) != public_key:
                    raise ValueError("the server sent a wrong public key for your account")
            self.events.put(("logged_in", channel, reply["username"], reply["id"], private_key, public_key))
        except Exception as e:  # show any problem to the user
            if sock:
                sock.close()
            self.events.put(("login_failed", f"Could not connect: {e}"))

    # ======================================================================
    # Main chat screen
    # ======================================================================
    def start_session(self, channel, username, user_id, private_key, public_key):
        try:
            self.keybook = KeyBook(KEYS_FILE, public_key)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            channel.close()
            self.auth_btn.config(state="normal", text="Create account" if self.mode == "signup" else "Sign in")
            return self.login_error(f"Cannot read your saved contact keys (known_keys.json): {e}")
        self.session += 1
        self.channel = channel
        self.connected = True
        self.username = username
        self.user_id = user_id
        self.private_key = private_key
        self.public_key = tuple(public_key)
        self.friends = {}        # name -> {"id", "online"}
        self.groups = {}         # gid -> {"name", "owner", "members"}
        self.online = set()
        self.requests_in = []
        self.requests_out = []
        self.chats = {}          # chat id (friend name or group id) -> list of entries
        self.unread = {}
        self.current = None
        self.contact_ids = []
        self.build_chat()
        threading.Thread(target=self.receive_loop, args=(channel, self.session), daemon=True).start()

    def build_chat(self):
        screen = self.new_screen(BG_CHAT)
        self.root.title(f"SecureChat - {self.username}")

        # ---- top bar ----
        top = tk.Frame(screen, bg=BG_DARK)
        top.pack(fill="x")
        tk.Label(top, text="SecureChat", font=("Segoe UI", 14, "bold"), fg="white", bg=BG_DARK).pack(
            side="left", padx=(14, 10), pady=8)
        tk.Label(top, text=f"{self.username}   ID #{self.user_id}", font=FONT_BOLD, fg="#e2e8f0",
                 bg=BG_DARK).pack(side="left")
        button(top, "Copy ID", self.copy_id, bg="#334155", font=FONT_SMALL, padx=6, pady=1).pack(
            side="left", padx=8)
        button(top, "Log out", self.logout, bg=RED, font=FONT_SMALL, padx=8, pady=1).pack(
            side="right", padx=(6, 12))
        tk.Checkbutton(top, text="Encryption details", variable=self.show_details, command=self.render_chat,
                       font=FONT_SMALL, fg="white", bg=BG_DARK, selectcolor=BG_DARK,
                       activebackground=BG_DARK, activeforeground="white").pack(side="right", padx=6)

        # notice bar (friend requests, errors, ...)
        self.notice_label = tk.Label(screen, text="", font=FONT_SMALL, bg="#fef9c3", fg="#713f12", anchor="w")

        body = tk.Frame(screen)
        body.pack(fill="both", expand=True)

        # ---- left: chats ----
        side = tk.Frame(body, bg=BG_SIDEBAR, width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        actions = tk.Frame(side, bg=BG_SIDEBAR)
        actions.pack(fill="x", padx=8, pady=(10, 4))
        button(actions, "+ Friend", self.add_friend, font=FONT_SMALL).pack(side="left", expand=True, fill="x")
        button(actions, "+ Group", self.new_group, font=FONT_SMALL).pack(side="left", expand=True, fill="x",
                                                                          padx=(6, 0))
        self.requests_btn = button(side, "Friend requests", self.show_requests, bg="#e2e8f0", fg=BG_DARK,
                                   font=FONT_SMALL)
        self.requests_btn.pack(fill="x", padx=8, pady=(0, 6))
        tk.Label(side, text="Chats", font=FONT_BOLD, bg=BG_SIDEBAR, fg=BG_DARK, anchor="w").pack(
            fill="x", padx=12)
        self.contact_list = tk.Listbox(side, font=("Segoe UI", 11), bd=0, highlightthickness=0, height=1,
                                       activestyle="none", bg=BG_SIDEBAR, selectbackground=ACCENT,
                                       selectforeground="white")
        self.contact_list.pack(fill="both", expand=True, padx=6)
        self.contact_list.bind("<<ListboxSelect>>", self.on_select_contact)
        tk.Label(side, text=f"My key fingerprint:\n{two_lines(cu.key_fingerprint(self.public_key))}",
                 font=FONT_SMALL, bg=BG_SIDEBAR, fg=TEXT_GREY, justify="left", anchor="w").pack(fill="x", padx=12, pady=8)

        # ---- right: conversation ----
        right = tk.Frame(body, bg=BG_CHAT)
        right.pack(side="left", fill="both", expand=True)

        header = tk.Frame(right, bg="white")
        header.pack(fill="x")
        self.header_buttons = tk.Frame(header, bg="white")
        self.header_buttons.pack(side="right", padx=10)
        self.chat_title = tk.Label(header, font=("Segoe UI", 12, "bold"), bg="white", fg=BG_DARK, anchor="w")
        self.chat_title.pack(fill="x", padx=12, pady=(8, 0))
        self.chat_subtitle = tk.Label(header, font=FONT_SMALL, bg="white", fg=TEXT_GREY, anchor="w",
                                      justify="left")
        self.chat_subtitle.pack(fill="x", padx=12, pady=(0, 8))

        # the input bar is packed FIRST at the bottom so it is always visible
        bottom = tk.Frame(right, bg="white")
        bottom.pack(side="bottom", fill="x")
        self.sticker_btn = button(bottom, "Sticker", self.choose_sticker, bg="#e2e8f0", fg=BG_DARK,
                                  font=FONT_SMALL)
        self.sticker_btn.pack(side="left", padx=(10, 0), pady=10, ipady=4)
        self.image_btn = button(bottom, "Image", self.send_image, bg="#e2e8f0", fg=BG_DARK, font=FONT_SMALL)
        self.image_btn.pack(side="left", padx=(6, 0), pady=10, ipady=4)
        self.voice_btn = button(bottom, "Voice", self.toggle_recording, bg="#e2e8f0", fg=BG_DARK,
                                font=FONT_SMALL)
        self.voice_btn.pack(side="left", padx=(6, 0), pady=10, ipady=4)
        self.recorder = None
        self.msg_entry = tk.Entry(bottom, font=("Segoe UI", 11), relief="flat", bg="#f1f5f9")
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(8, 6), pady=10, ipady=6)
        self.msg_entry.bind("<Return>", lambda _e: self.send_message())
        self.send_btn = button(bottom, "Send", self.send_message, padx=18)
        self.send_btn.pack(side="right", padx=(0, 10), pady=10, ipady=2)

        text_frame = tk.Frame(right, bg=BG_CHAT)
        text_frame.pack(fill="both", expand=True)
        scroll = tk.Scrollbar(text_frame)
        scroll.pack(side="right", fill="y")
        self.chat_text = tk.Text(text_frame, bg=BG_CHAT, bd=0, wrap="word", font=FONT, height=1,
                                 state="disabled", yscrollcommand=scroll.set, padx=10, pady=10,
                                 cursor="arrow")
        self.chat_text.pack(fill="both", expand=True)
        scroll.config(command=self.chat_text.yview)

        t = self.chat_text
        t.tag_config("me", justify="right", background=MY_BUBBLE, lmargin1=140, lmargin2=140, rmargin=8,
                     spacing1=6, font=("Segoe UI", 11))
        t.tag_config("them", justify="left", background=THEIR_BUBBLE, lmargin1=8, lmargin2=8, rmargin=140,
                     spacing1=6, font=("Segoe UI", 11))
        t.tag_config("sender_me", justify="right", foreground=ACCENT_DARK, font=FONT_BOLD, spacing1=8)
        t.tag_config("sender_them", justify="left", foreground="#7c3aed", font=FONT_BOLD, spacing1=8,
                     lmargin1=8)
        t.tag_config("meta_me", justify="right", foreground=TEXT_GREY, font=FONT_SMALL, rmargin=8)
        t.tag_config("meta_them", justify="left", foreground=TEXT_GREY, font=FONT_SMALL, lmargin1=8)
        t.tag_config("detail_me", justify="right", foreground="#475569", font=FONT_MONO, rmargin=8)
        t.tag_config("detail_them", justify="left", foreground="#475569", font=FONT_MONO, lmargin1=8)
        t.tag_config("bad", foreground=RED, font=FONT_BOLD)
        t.tag_config("system", justify="center", foreground=TEXT_GREY, font=("Segoe UI", 9, "italic"),
                     spacing1=8, spacing3=4)
        t.tag_config("big", justify="center", foreground=BG_DARK, font=("Segoe UI", 13, "bold"), spacing1=40)
        t.tag_config("img_me", justify="right", rmargin=8, spacing1=4)
        t.tag_config("img_them", justify="left", lmargin1=8, spacing1=4)
        t.tag_config("voice", foreground=ACCENT_DARK, font=("Segoe UI", 11, "bold"))
        t.tag_config("link", foreground=ACCENT_DARK, font=("Segoe UI", 9, "underline"))

        self.refresh_contacts()
        self.render_chat()

    # ---------------------------- small helpers ---------------------------
    def show_notice(self, text):
        self.notice_label.config(text="   " + text)
        self.notice_label.pack(fill="x", after=self.screen.winfo_children()[0])
        self.root.bell()
        token = object()
        self._notice_token = token
        self.root.after(6000, lambda: self._hide_notice(token))

    def _hide_notice(self, token):
        if getattr(self, "_notice_token", None) is token and self.notice_label.winfo_exists():
            self.notice_label.pack_forget()

    def copy_id(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.user_id)
        self.show_notice(f"Your ID {self.user_id} was copied - send it to a friend so they can add you")

    def send(self, obj):
        try:
            self.channel.send(obj)
            return True
        except OSError as e:
            messagebox.showerror("SecureChat", f"Not connected: {e}")
            return False

    def chat_name(self, cid):
        return self.groups[cid]["name"] if cid in self.groups else cid

    # ---------------------------- chat list -------------------------------
    def refresh_contacts(self):
        groups = sorted(self.groups, key=lambda g: self.groups[g]["name"].lower())
        friends = sorted(self.friends, key=lambda f: (f not in self.online, f))
        self.contact_ids = groups + friends
        self.contact_list.delete(0, "end")
        for cid in self.contact_ids:
            if cid in self.groups:
                label = f"  #  {self.groups[cid]['name']}"
            elif cid in self.online:
                label = f"  ●  {cid}"
            else:
                label = f"  ○  {cid}"
            if self.unread.get(cid):
                label += f"   [{self.unread[cid]}]"
            self.contact_list.insert("end", label)
            if cid in self.friends and cid not in self.online:
                self.contact_list.itemconfig("end", fg=TEXT_GREY)
        if self.current in self.contact_ids:
            idx = self.contact_ids.index(self.current)
            self.contact_list.selection_set(idx)
            self.contact_list.see(idx)

        n = len(self.requests_in)
        self.requests_btn.config(text=f"Friend requests ({n} new)" if n else "Friend requests",
                                 bg="#fde68a" if n else "#e2e8f0")

    def auto_select_chat(self):
        """Open a chat by itself, so you can type right away: the chat with the newest
        message, or else the first group / friend in the list."""
        if not self.contact_ids:
            return
        def newest(cid):
            entries = self.chats.get(cid) or [{}]
            return entries[-1].get("seq", 0)
        best = max(self.contact_ids, key=newest)
        self.current = best if newest(best) > 0 else self.contact_ids[0]
        self.unread[self.current] = 0
        self.refresh_contacts()

    def on_select_contact(self, _event):
        sel = self.contact_list.curselection()
        if not sel:
            return
        cid = self.contact_ids[sel[0]]
        if cid != self.current or self.unread.get(cid):
            self.current = cid
            self.unread[cid] = 0
            self.refresh_contacts()
            self.render_chat()
        self.msg_entry.focus_set()

    # ---------------------------- rendering -------------------------------
    def render_header(self):
        for w in self.header_buttons.winfo_children():
            w.destroy()
        cid = self.current
        if cid is None:
            self.chat_title.config(text="Welcome, " + self.username)
            self.chat_subtitle.config(text="Choose a chat on the left, or add a friend with their ID")
        elif cid in self.groups:
            g = self.groups[cid]
            members = ", ".join(m + (" (online)" if m in self.online and m != self.username else "")
                                for m in g["members"])
            self.chat_title.config(text=f"#  {g['name']}")
            self.chat_subtitle.config(text=f"{len(g['members'])} members: {members}")
            button(self.header_buttons, "Leave", self.leave_group, bg=RED, font=FONT_SMALL).pack(
                side="right", padx=(6, 0))
            button(self.header_buttons, "+ Member", self.add_member, font=FONT_SMALL).pack(side="right")
        else:
            status = "online" if cid in self.online else "offline - will get your messages later"
            if cid in self.keybook.pending:
                key_text = "KEY CHANGED - check it before you write"
            elif self.keybook.is_compared(cid):
                key_text = "key compared ✓"
            else:
                key_text = "key saved, not compared yet"
            fid = self.friends.get(cid, {}).get("id", "?")
            self.chat_title.config(text=cid)
            self.chat_subtitle.config(text=f"ID #{fid}   |   {status}   |   {key_text}")
            button(self.header_buttons, "Remove friend", self.remove_friend, bg="#94a3b8",
                   font=FONT_SMALL).pack(side="right")
            button(self.header_buttons, "Check key", lambda: self.check_key(cid),
                   bg=RED if cid in self.keybook.pending else ACCENT, font=FONT_SMALL).pack(side="right", padx=6)
        state = "normal" if cid is not None else "disabled"
        for widget in (self.msg_entry, self.send_btn, self.sticker_btn, self.image_btn):
            widget.config(state=state)
        if self.recorder is None:
            self.voice_btn.config(state=state)

    def render_chat(self):
        if self.screen is None or not hasattr(self, "chat_text"):
            return
        self.render_header()
        t = self.chat_text
        t.config(state="normal")
        t.delete("1.0", "end")
        if self.current is None:
            t.insert("end", "Welcome to SecureChat\n", "big")
            t.insert("end", "You have no chats yet - add a friend first:\n"
                            f"give your ID  #{self.user_id}  to a friend, or press  + Friend  and type their ID.\n"
                            "When they accept, their name appears on the left and you can start chatting.\n"
                            "Every message is end-to-end encrypted - the server does not hold the keys.\n", "system")
        elif not self.chats.get(self.current):
            t.insert("end", "No messages yet. Messages here are end-to-end encrypted.\n", "system")
        for entry in self.chats.get(self.current, []):
            self.insert_entry(entry, self.current in self.groups)
        t.config(state="disabled")
        t.see("end")

    def insert_entry(self, entry, is_group):
        t = self.chat_text
        if entry["kind"] == "system":
            t.insert("end", f"{entry['text']}\n", "system")
            return
        side = "me" if entry["mine"] else "them"
        if is_group:
            t.insert("end", ("You" if entry["mine"] else entry["from"]) + "\n", f"sender_{side}")
        content = entry["content"]
        if content["t"] == "text":
            t.insert("end", f"  {content['text']}  \n", side)
        elif content["t"] == "voice":
            seconds = int(round(content.get("dur") or wav_duration(entry.get("data", b""))))
            start = t.index("end-1c")
            t.insert("end", f"  ▶  Voice message  {seconds // 60}:{seconds % 60:02d}  ", (side, "voice"))
            t.insert("end", "  save  ", (side, "link"))
            t.insert("end", "\n", side)
            self.bind_click(f"play{id(entry)}", f"{start}", f"{start} lineend -8c",
                            lambda en=entry: self.play_entry(en))
            self.bind_click(f"save{id(entry)}", f"{start} lineend -8c", f"{start} lineend",
                            lambda en=entry: self.save_voice(en))
        else:
            # image or sticker: put the picture inside the text widget
            start = t.index("end-1c")
            photo = self.entry_photo(entry)
            if photo is not None:
                t.image_create("end", image=photo, padx=4, pady=2)
            else:
                t.insert("end", "[image cannot be shown]" if content["t"] == "image" else "[sticker]")
            t.insert("end", "\n")
            t.tag_add(f"img_{side}", start, "end-1c")
            if content["t"] == "image":
                self.bind_click(f"open{id(entry)}", start, "end-1c", lambda en=entry: self.open_image(en))
            elif content["t"] == "sound":
                self.bind_click(f"snd{id(entry)}", start, "end-1c", lambda en=entry: self.play_entry(en))
        sig = {"ok": "✓ signature verified", "old": "old message - sender not verified"}.get(
            entry["verified"], "✗ SIGNATURE INVALID")
        meta = entry["time"]
        if content["t"] == "image":
            meta += f"   {len(entry.get('data', b'')) // 1024} KB image - click to open"
        elif content["t"] == "voice":
            meta += f"   {len(entry.get('data', b'')) // 1024} KB - click to play"
        elif content["t"] == "sound":
            meta += "   voice sticker - click to play"
        t.insert("end", f"{meta}   ", f"meta_{side}")
        t.insert("end", f"{sig}\n", (f"meta_{side}",) if entry["verified"] != "bad" else (f"meta_{side}", "bad"))
        if self.show_details.get():
            p = entry["payload"]
            lines = [
                f"Encrypted {content['t']}  ->  AES-CBC ciphertext: {len(p['ciphertext']):,} Base64 chars",
                f"   {short(p['ciphertext'])}",
                f"IV: {p['iv']}",
                f"AES key RSA-encrypted for: {', '.join(p['keys'])}",
                f"SHA-256(content): {entry['hash'][:40]}...",
                f"RSA signature of the encrypted message: {short(p['signature'], 40)}",
            ]
            t.insert("end", "\n".join(lines) + "\n", f"detail_{side}")

    # ---------------------------- pictures --------------------------------
    def make_photo(self, data: bytes, max_w: int, max_h: int):
        """Turn image bytes into a Tk picture no bigger than max_w x max_h."""
        if Image is not None:
            im = Image.open(io.BytesIO(data))
            im = ImageOps.exif_transpose(im)
            im.thumbnail((max_w, max_h))
            return ImageTk.PhotoImage(im, master=self.root)
        photo = tk.PhotoImage(master=self.root, data=base64.b64encode(data).decode("ascii"))  # PNG / GIF
        factor = max(1, math.ceil(max(photo.width() / max_w, photo.height() / max_h)))
        return photo.subsample(factor) if factor > 1 else photo

    def sticker_photo(self, name):
        if not hasattr(self, "sticker_cache"):
            self.sticker_cache = {}
        if name not in self.sticker_cache:
            path = os.path.join(STICKER_DIR, name + ".png")
            ok = safe_name(name) and os.path.exists(path)
            self.sticker_cache[name] = tk.PhotoImage(master=self.root, file=path) if ok else None
        return self.sticker_cache[name]

    def bind_click(self, tag, start, end, action):
        """Make a part of the chat text clickable (hand cursor)."""
        t = self.chat_text
        t.tag_add(tag, start, end)
        t.tag_bind(tag, "<Button-1>", lambda _e: action())
        t.tag_bind(tag, "<Enter>", lambda _e: t.config(cursor="hand2"))
        t.tag_bind(tag, "<Leave>", lambda _e: t.config(cursor="arrow"))

    def sound_icon(self, name):
        if not hasattr(self, "sound_icons"):
            self.sound_icons = {}
        if name not in self.sound_icons:
            path = os.path.join(SOUND_DIR, name + ".png")
            ok = safe_name(name) and os.path.exists(path)
            self.sound_icons[name] = tk.PhotoImage(master=self.root, file=path).subsample(2) if ok else None
        return self.sound_icons[name]

    def entry_photo(self, entry):
        """The picture of an image/sticker message (made once, then reused)."""
        if "photo" not in entry:
            try:
                if entry["content"]["t"] == "sticker":
                    entry["photo"] = self.sticker_photo(entry["content"].get("id", ""))
                elif entry["content"]["t"] == "sound":
                    entry["photo"] = self.sound_icon(entry["content"].get("id", ""))
                else:
                    entry["photo"] = self.make_photo(entry.get("data", b""), 280, 220)
            except Exception:
                entry["photo"] = None
        return entry["photo"]

    def open_image(self, entry):
        data = entry.get("data")
        if not data:
            return
        win = tk.Toplevel(self.root, bg="black")
        win.title(entry["content"].get("name", "image"))
        try:
            photo = self.make_photo(data, int(self.root.winfo_screenwidth() * 0.8),
                                    int(self.root.winfo_screenheight() * 0.75))
            label = tk.Label(win, image=photo, bg="black")
            label.image = photo     # keep a reference, or Tk forgets the picture
            label.pack()
        except Exception:
            tk.Label(win, text="This image cannot be shown on this device", fg="white", bg="black",
                     padx=40, pady=40).pack()
        bar = tk.Frame(win, bg="black")
        bar.pack(fill="x")
        tk.Label(bar, text=f"from {entry['from']}  |  {len(data) // 1024} KB  |  decrypted on this device",
                 font=FONT_SMALL, fg="#cbd5e1", bg="black").pack(side="left", padx=8)
        button(bar, "Save image...", lambda: self.save_image(entry, win), font=FONT_SMALL).pack(
            side="right", padx=8, pady=6)

    def save_image(self, entry, parent):
        ext = {"jpeg": ".jpg", "png": ".png", "gif": ".gif"}.get(entry["content"].get("fmt"), ".img")
        base = os.path.splitext(os.path.basename(entry["content"].get("name", "image")))[0] or "image"
        path = filedialog.asksaveasfilename(parent=parent, title="Save image", defaultextension=ext,
                                            initialfile=base + ext)
        if path:
            with open(path, "wb") as f:
                f.write(entry["data"])

    def choose_sticker(self):
        if self.current is None:
            return
        win = tk.Toplevel(self.root, bg="white", padx=10, pady=10)
        win.title("Stickers")
        win.transient(self.root)
        names = sticker_names()
        if not names:
            tk.Label(win, text="The 'stickers' folder was not found next to client.py", bg="white",
                     fg=RED).pack()
            return
        win.photos = []
        tk.Label(win, text="Stickers", font=FONT_BOLD, bg="white", fg=BG_DARK).grid(
            row=0, column=0, columnspan=5, sticky="w")
        for i, name in enumerate(names):
            photo = self.sticker_photo(name)
            if photo is None:
                continue
            small = photo.subsample(2)
            win.photos.append(small)
            tk.Button(win, image=small, bd=0, bg="white", activebackground="#e0f2fe", cursor="hand2",
                      command=lambda n=name: (self.send_content({"t": "sticker", "id": n}), win.destroy())
                      ).grid(row=1 + i // 5, column=i % 5, padx=4, pady=4)

        sounds = sound_names()
        if sounds:
            row = 2 + (len(names) - 1) // 5
            tk.Label(win, text="Voice stickers  (right-click = listen first)", font=FONT_BOLD, bg="white",
                     fg=BG_DARK).grid(row=row, column=0, columnspan=5, sticky="w", pady=(10, 0))
            for i, name in enumerate(sounds):
                icon = self.sound_icon(name)
                b = tk.Button(win, image=icon, bd=0, bg="white", activebackground="#e0f2fe", cursor="hand2",
                              command=lambda n=name: (self.send_content({"t": "sound", "id": n}),
                                                      self.play_sound_sticker(n), win.destroy()))
                b.grid(row=row + 1 + i // 5, column=i % 5, padx=4, pady=4)
                b.bind("<Button-3>", lambda _e, n=name: self.play_sound_sticker(n))

    # ---------------------------- sound -----------------------------------
    def play_sound_sticker(self, name):
        path = os.path.join(SOUND_DIR, name + ".wav")
        if safe_name(name) and os.path.exists(path):
            with open(path, "rb") as f:
                return play_wav(f.read())
        return False

    def play_entry(self, entry):
        content = entry["content"]
        if content["t"] == "voice":
            ok = play_wav(entry.get("data", b""))
        else:
            ok = self.play_sound_sticker(content.get("id", ""))
        if not ok:
            self.show_notice("This device cannot play sound - use 'save' and open the file")

    def save_voice(self, entry):
        path = filedialog.asksaveasfilename(parent=self.root, title="Save voice message",
                                            defaultextension=".wav", initialfile=f"voice_{entry['from']}.wav")
        if path:
            with open(path, "wb") as f:
                f.write(entry.get("data", b""))

    def toggle_recording(self):
        """First click: start recording. Second click: stop, encrypt and send."""
        if self.recorder is None:
            if self.current is None:
                return
            if sounddevice is None:
                return messagebox.showwarning(
                    "SecureChat", "Voice recording needs two libraries:\n\npip install sounddevice numpy\n\n"
                                  "(You can still listen to voice messages without them.)")
            try:
                self.recorder = VoiceRecorder()
            except Exception as e:
                self.recorder = None
                return messagebox.showwarning("SecureChat", f"Cannot use the microphone:\n{e}")
            stop_sound()
            self.record_chat = self.current
            self.show_notice(f"Recording from: {self.recorder.device_name.strip()}   "
                             f"(press the red button to stop and send)")
            self.voice_btn.config(bg=RED, fg="white")
            self.update_recording()
        else:
            self.finish_recording(send=True)

    def update_recording(self):
        if self.recorder is None:
            return
        sec = self.recorder.seconds()
        if sec >= MAX_VOICE_SECONDS:
            return self.finish_recording(send=True)
        self.voice_btn.config(text=f"Stop + send  {int(sec) // 60}:{int(sec) % 60:02d}")
        self.root.after(200, self.update_recording)

    def finish_recording(self, send):
        recorder, self.recorder = self.recorder, None
        self.voice_btn.config(text="Voice", bg="#e2e8f0", fg=BG_DARK)
        if recorder is None:
            return
        data = recorder.stop()
        seconds = wav_duration(data)
        if not send or seconds < 0.5:
            return
        if self.current != self.record_chat:          # user switched chat while recording
            self.current = self.record_chat
            self.refresh_contacts()
            self.render_chat()
        self.send_content({"t": "voice", "dur": round(seconds, 1),
                           "data": base64.b64encode(data).decode("ascii")})

    def send_image(self):
        if self.current is None:
            return
        path = filedialog.askopenfilename(
            parent=self.root, title="Choose an image",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif *.bmp *.webp"), ("All files", "*.*")])
        if not path:
            return
        try:
            data, fmt = prepare_image(path)
        except (ValueError, OSError) as e:
            return messagebox.showwarning("SecureChat", str(e))
        self.send_content({"t": "image", "name": os.path.basename(path)[:60], "fmt": fmt, "size": len(data),
                           "data": base64.b64encode(data).decode("ascii")})

    def add_entry(self, cid, entry, notify=True):
        self.seq = getattr(self, "seq", 0) + 1
        entry["seq"] = self.seq                  # order of arrival -> "most recent chat"
        self.chats.setdefault(cid, []).append(entry)
        if cid == self.current:
            t = self.chat_text
            t.config(state="normal")
            if len(self.chats[cid]) == 1:
                t.delete("1.0", "end")
            self.insert_entry(entry, cid in self.groups)
            t.config(state="disabled")
            t.see("end")
        elif entry["kind"] == "msg" and not entry["mine"]:
            self.unread[cid] = self.unread.get(cid, 0) + 1
            if notify:
                self.root.bell()

    # ---------------------------- sending ---------------------------------
    def send_message(self):
        text = self.msg_entry.get().strip()
        if text and self.send_content({"t": "text", "text": text}):
            self.msg_entry.delete(0, "end")

    def send_content(self, content):
        """Encrypt + sign any content (text, image, sticker) and send it to the current chat."""
        cid = self.current
        if cid is None:
            return False
        if not self.connected:
            messagebox.showwarning("SecureChat", "Not connected to the server")
            return False
        members = self.groups[cid]["members"] if cid in self.groups else [self.username, cid]
        changed = [m for m in members if m in self.keybook.pending]
        if changed:
            for m in changed:
                self.check_key(m)
            if any(m in self.keybook.pending for m in members):
                return False            # not accepted -> do not send
        recipients = {m: self.keybook.key(m) for m in members}
        missing = [m for m, key in recipients.items() if key is None and m != self.username]
        if missing:
            messagebox.showwarning("SecureChat", f"No valid public key for {', '.join(missing)}")
            return False
        recipients[self.username] = self.public_key      # so we can read it later on any device

        plain = pack_content(content)
        payload = cu.encrypt_message(plain, self.private_key, recipients, self.username, cid)
        if not self.send({"type": "msg", "to": cid, "payload": payload}):
            return False
        self.add_entry(cid, self.make_entry(self.username, cid, plain, "ok", payload,
                                            datetime.now().strftime("%H:%M")))
        self.refresh_contacts()
        return True

    def make_entry(self, sender, to, plain, verified, payload, time_text):
        content = unpack_content(plain)
        entry = {"kind": "msg", "from": sender, "to": to, "mine": sender == self.username, "time": time_text,
                 "verified": verified, "payload": payload, "hash": cu.sha256_hex(plain)}
        if content["t"] in ("image", "voice"):
            try:
                entry["data"] = base64.b64decode(content.get("data", ""))
            except ValueError:
                entry["data"] = b""
            content = {k: v for k, v in content.items() if k != "data"}   # keep only one copy
        entry["content"] = content
        return entry

    # ---------------------------- receiving -------------------------------
    def receive_loop(self, channel, session):
        """Background thread: read from the server until the connection ends."""
        try:
            while True:
                msg = channel.recv()
                if msg is None:
                    break
                self.events.put(("net", session, msg))
        except (OSError, ValueError):
            pass
        channel.close()
        self.events.put(("disconnected", session))

    # ---------------------------- contact keys ----------------------------
    def see_key(self, name, key):
        """The server told us a contact's key: save the first one, warn if it is different later."""
        before = self.keybook.pending.get(name)
        try:
            result = self.keybook.see(name, key)
        except (OSError, ValueError) as e:
            return self.show_notice(f"The key of {name} could not be saved: {e}")
        if result == "changed" and self.keybook.pending[name] != before:
            self.show_notice(f"WARNING: the key of {name} changed. Press 'Check key' before you write.")
        elif result == "invalid":
            self.show_notice(f"WARNING: the server sent an invalid key for {name}")

    def signature_status(self, payload, sender, to):
        """Uses only our own key or the key saved on this computer, never one from the message."""
        key = self.public_key if sender == self.username else self.keybook.key(sender)
        return cu.check_signature(payload, sender, to, key)

    def check_key(self, name):
        """Compare fingerprints with a contact, and accept a changed key only if they match."""
        new = self.keybook.pending.get(name)
        key = new or self.keybook.key(name)
        if key is None:
            return messagebox.showinfo("Check key", f"No key saved for {name} yet")
        text = ""
        if new:
            text = (f"The server sent a DIFFERENT key for {name}.\n"
                    "They may have made a new account, or somebody may be pretending to be them.\n\n"
                    f"Old key:\n{two_lines(cu.key_fingerprint(self.keybook.key(name)))}\n\n")
        text += (f"{'New key' if new else 'Key'} of {name}:\n{two_lines(cu.key_fingerprint(key))}\n\n"
                 f"Call or meet {name} and compare this with \"My key fingerprint\" in their app. "
                 "Do not compare it inside SecureChat.\n\nIs it exactly the same?")
        if not messagebox.askyesno("Check key", text, icon="warning" if new else "question", default="no"):
            return
        try:
            self.keybook.confirm(name, key)
        except (OSError, ValueError) as e:
            return messagebox.showerror("Check key", f"The key could not be saved: {e}")
        for entries in self.chats.values():
            for entry in entries:
                if entry.get("from") == name:
                    entry["verified"] = self.signature_status(entry["payload"], name, entry["to"])
        self.render_chat()

    def process_message(self, m, notify):
        sender, to = m["from"], m["to"]
        mine = sender == self.username
        cid = to if to.startswith("#") else (to if mine else sender)
        try:
            plain = cu.decrypt_message(m["payload"], self.username, self.private_key)
            if not mine:
                self.see_key(sender, m.get("sender_key"))
            status = self.signature_status(m["payload"], sender, to)
        except Exception:
            plain, status = "[this message could not be decrypted]", "bad"
        stamp = m.get("time", "")
        today = datetime.now().strftime("%Y-%m-%d")
        shown = stamp[11:] if stamp.startswith(today) else stamp[5:]
        self.add_entry(cid, self.make_entry(sender, to, plain, status, m["payload"], shown), notify)

    def handle_network(self, msg):
        kind = msg.get("type")
        if kind == "state":
            self.friends = {f["name"]: f for f in msg["friends"]}
            self.groups = {g["gid"]: g for g in msg["groups"]}
            for name, key in msg["keys"].items():
                if name != self.username:
                    self.see_key(name, key)
            self.online = set(msg["online"])
            self.requests_in = msg["requests_in"]
            self.requests_out = msg["requests_out"]
            if self.current is not None and self.current not in self.friends and self.current not in self.groups:
                self.current = None
            self.refresh_contacts()
            if self.current is None:
                self.auto_select_chat()
            self.render_chat()
            if self.requests_win is not None and self.requests_win.winfo_exists():
                self.fill_requests()
        elif kind == "history":
            for m in msg["messages"]:
                self.process_message(m, notify=False)
            self.refresh_contacts()
            self.render_chat()
        elif kind == "msg":
            self.process_message(msg, notify=True)
            self.refresh_contacts()
        elif kind == "notice":
            self.show_notice(msg.get("text", ""))
        elif kind == "kicked":
            self.connected = False
            self.channel.shutdown()
            self.show_login(message=msg.get("text", "You were signed out."))

    # ---------------------------- event pump ------------------------------
    def process_events(self):
        # only this thread takes from the queue, so empty() is reliable here
        while not self.events.empty():
            event = self.events.get_nowait()
            name = event[0]
            if name == "status":
                self.login_status.config(text=event[1], fg=TEXT_GREY)
            elif name == "login_failed":
                self.auth_btn.config(state="normal",
                                     text="Create account" if self.mode == "signup" else "Sign in")
                self.login_error(event[1])
            elif name == "logged_in":
                self.start_session(*event[1:])
            elif name == "net" and event[1] == self.session and self.connected:
                self.handle_network(event[2])
            elif name == "disconnected" and event[1] == self.session and self.connected:
                self.connected = False
                self.show_login(message="Connection to the server was lost. Please sign in again.")
        self.root.after(100, self.process_events)

    # ======================================================================
    # Friends and groups
    # ======================================================================
    def add_friend(self):
        uid = simpledialog.askstring("Add friend", "Type your friend's ID (6 digits):", parent=self.root)
        if uid and uid.strip():
            self.send({"type": "friend_request", "id": uid.strip().lstrip("#")})

    def remove_friend(self):
        name = self.current
        if name in self.friends and messagebox.askyesno("Remove friend", f"Remove {name} from your friends?"):
            self.send({"type": "remove_friend", "name": name})

    def show_requests(self):
        if self.requests_win is not None and self.requests_win.winfo_exists():
            self.requests_win.lift()
            return
        self.requests_win = tk.Toplevel(self.root, bg="white", padx=16, pady=12)
        self.requests_win.title("Friend requests")
        self.requests_win.geometry("380x320")
        self.fill_requests()

    def fill_requests(self):
        win = self.requests_win
        for w in win.winfo_children():
            w.destroy()
        tk.Label(win, text=f"Your ID: #{self.user_id}", font=FONT_BOLD, bg="white", fg=BG_DARK).pack(anchor="w")
        tk.Label(win, text="Requests you received", font=FONT_BOLD, bg="white", fg=ACCENT_DARK).pack(
            anchor="w", pady=(10, 4))
        if not self.requests_in:
            tk.Label(win, text="No new requests", font=FONT_SMALL, bg="white", fg=TEXT_GREY).pack(anchor="w")
        for r in self.requests_in:
            row = tk.Frame(win, bg="white")
            row.pack(fill="x", pady=2)
            tk.Label(row, text=f"{r['name']}  (#{r['id']})", font=FONT, bg="white").pack(side="left")
            button(row, "Decline", lambda n=r["name"]: self.respond(n, False), bg="#94a3b8",
                   font=FONT_SMALL).pack(side="right")
            button(row, "Accept", lambda n=r["name"]: self.respond(n, True), bg=GREEN,
                   font=FONT_SMALL).pack(side="right", padx=4)
        tk.Label(win, text="Requests you sent (waiting)", font=FONT_BOLD, bg="white", fg=ACCENT_DARK).pack(
            anchor="w", pady=(14, 4))
        if not self.requests_out:
            tk.Label(win, text="None", font=FONT_SMALL, bg="white", fg=TEXT_GREY).pack(anchor="w")
        for r in self.requests_out:
            tk.Label(win, text=f"{r['name']}  (#{r['id']})  - waiting...", font=FONT, bg="white",
                     fg=TEXT_GREY).pack(anchor="w")

    def respond(self, name, accept):
        self.send({"type": "friend_respond", "name": name, "accept": accept})

    def pick_friends_dialog(self, title, choices, with_name, on_ok):
        """Small window: optional group name + a checkbox for every friend."""
        win = tk.Toplevel(self.root, bg="white", padx=16, pady=12)
        win.title(title)
        win.transient(self.root)
        name_var = tk.StringVar()
        if with_name:
            tk.Label(win, text="Group name", font=FONT_BOLD, bg="white").pack(anchor="w")
            e = tk.Entry(win, textvariable=name_var, font=FONT, relief="solid", bd=1, width=30)
            e.pack(fill="x", pady=(2, 10), ipady=3)
            e.focus_set()
        tk.Label(win, text="Choose friends", font=FONT_BOLD, bg="white").pack(anchor="w")
        checks = {}
        if not choices:
            tk.Label(win, text="No friends to choose - add friends first", font=FONT_SMALL, bg="white",
                     fg=TEXT_GREY).pack(anchor="w")
        for f in choices:
            var = tk.BooleanVar()
            tk.Checkbutton(win, text=f, variable=var, font=FONT, bg="white", anchor="w").pack(fill="x")
            checks[f] = var

        def ok():
            chosen = [f for f, v in checks.items() if v.get()]
            if with_name and not name_var.get().strip():
                return messagebox.showwarning(title, "Please type a group name", parent=win)
            on_ok(name_var.get().strip(), chosen)
            win.destroy()

        button(win, "OK", ok).pack(fill="x", pady=(12, 0))

    def new_group(self):
        self.pick_friends_dialog("New group", sorted(self.friends), True,
                                 lambda name, members: self.send(
                                     {"type": "create_group", "name": name, "members": members}))

    def add_member(self):
        g = self.groups.get(self.current)
        if not g:
            return
        gid = self.current
        choices = sorted(f for f in self.friends if f not in g["members"])

        def add(_name, chosen):
            for f in chosen:
                self.send({"type": "group_add", "gid": gid, "name": f})
        self.pick_friends_dialog(f"Add to {g['name']}", choices, False, add)

    def leave_group(self):
        g = self.groups.get(self.current)
        if g and messagebox.askyesno("Leave group", f"Leave the group '{g['name']}'?"):
            self.send({"type": "group_leave", "gid": self.current})

    # ======================================================================
    # Log out / close
    # ======================================================================
    def logout(self):
        if self.connected:
            try:
                self.channel.send({"type": "logout"})
            except OSError:
                pass
            self.connected = False
            self.channel.shutdown()
        if self.requests_win is not None and self.requests_win.winfo_exists():
            self.requests_win.destroy()
        self.private_key = None
        self.show_login(message="")

    def on_close(self):
        self.stop_recording_quietly()
        stop_sound()
        if self.connected:
            try:
                self.channel.send({"type": "logout"})
            except OSError:
                pass
            self.channel.shutdown()
        self.root.destroy()


def main():
    root = tk.Tk()
    SecureChatApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
