<div align="center">

# 🔒 SecureChat

**A multi-client chat app over TCP with end-to-end encryption, built from scratch in Python.**

Text · Photos · Voice messages · Stickers · Groups · Friend requests · Offline delivery

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Crypto](https://img.shields.io/badge/crypto-DH%20%7C%20RSA%20%7C%20AES%20%7C%20SHA--256-0ea5e9)
![Platforms](https://img.shields.io/badge/runs%20on-Windows%20%7C%20Android-16a34a)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

<img src="screenshots/4_group_chat.png" width="720" alt="SecureChat group chat">

</div>

---

## About

SecureChat is a WhatsApp-style messenger I built for a **cryptography course project**. Many users on
laptops and Android phones talk through one **multi-threaded TCP server**. Every message is
**end-to-end encrypted**, so even the server that stores and forwards the messages **cannot read them**.

The cryptography comes from the course: **Diffie-Hellman, RSA (implemented by hand), AES, and SHA-256**,
combined the way real secure messengers combine them.

## Features

| | |
|---|---|
| 🔐 **End-to-end encryption** | Every message, photo, voice note and sticker is encrypted with AES; the key is locked with each member's RSA key. |
| ✍️ **Digital signatures** | Each message is signed (SHA-256 + RSA), and the app shows **✓ signature verified**. |
| 👤 **Accounts** | Create account / sign in / log out. **The password never leaves the device.** |
| 🆔 **Friends by ID** | Each user gets a 6-digit ID; send friend requests, accept or decline. |
| 👥 **Groups** | Create groups, add members, leave. |
| 🖼️ **Photos** | Auto-resized, click to open full size and save. |
| 🎙️ **Voice messages** | Record up to 60 s; picks the real microphone automatically. |
| 😀 **Stickers + voice stickers** | 16 stickers and 10 sound stickers (Ta-da!, Clap!, Boing…). |
| 📬 **Offline delivery** | Messages wait on the server (encrypted) until the friend signs in. |
| 💻📱 **Multi-device** | Same account on laptop and phone; history syncs, still end-to-end encrypted. |
| 🌐 **Download website** | The server also hosts a page where friends download a ready-to-run app. |

<p align="center">
  <img src="screenshots/5_images_and_stickers.png" width="32%" alt="Photos and stickers">
  <img src="screenshots/8_voice_messages.png" width="32%" alt="Voice messages">
  <img src="screenshots/6_sticker_picker.png" width="22%" alt="Sticker picker">
</p>

## How it works

![Architecture](scenario.png)

### 1. Secure channel: Diffie-Hellman + SHA-256 + AES-256
Client and server run a **Diffie-Hellman** key exchange (RFC 3526 2048-bit group, `g = 2`).
`SHA-256(g^ab mod p)` becomes an **AES-256** key, and every packet after this is encrypted.
Someone sniffing the network sees no usernames, no IDs and no friend lists.

### 2. Accounts: the password never leaves the device
The client turns the password into two keys with **PBKDF2-SHA256** (100,000 rounds):
- `auth_key` is sent to prove identity. The server stores only `PBKDF2(auth_key, random salt)`,
  which is a hash of a hash.
- `enc_key` is **never sent**. It AES-encrypts the user's RSA private key, so the server can store it
  (for multi-device sign-in) but **can't use it**.

### 3. End-to-end messages: hybrid RSA + AES + signatures
1. A fresh random **AES-128** key encrypts the content (AES-CBC, random IV).
2. That key is encrypted with the **RSA public key** of every chat member, including the sender's own key
   (so the sender can read their sent messages on another device).
3. `SHA-256(content)` is **signed** with the sender's RSA private key.
4. Bytes become text with **Base64** (encoding, not encryption).

The encrypted content is a small JSON object (`{"t":"text"|"image"|"voice"|"sticker"|"sound", ...}`),
so **the server can't even tell whether you sent text, a photo or a voice note**.

### 4. RSA, implemented by hand
`p`, `q` are 512-bit primes from the **Miller-Rabin** test. Then `n = p·q`, `φ = (p−1)(q−1)`, `e = 65537`,
and `d = e⁻¹ mod φ` using the **extended Euclidean algorithm**.

### 5. Networking and threads
- TCP is a stream, so every message is framed as `[4-byte length][body]`.
- **Server:** one `threading.Thread` per client. Shared state is protected by a `threading.RLock`.
- **Client:** the Tkinter window runs in the main thread, and a network thread passes messages through a `queue.Queue`.

## Quick start

```bash
pip install -r requirements.txt     # pycryptodome, pillow, sounddevice, numpy
python server.py                    # chat server on 5555 + download website on 8080
python client.py                    # open as many clients as you like
```

1. In the client, click **"New here? Create an account"**.
2. Press **+ Friend** and type a friend's 6-digit ID. They accept it under **Friend requests**.
3. Chat, or use **Image**, **Voice** or **Sticker**. Tick **Encryption details** to see the ciphertext and signatures.

**Android:** run `client.py` in the **Pydroid 3** app. See [SETUP_PHONE_AND_INTERNET.md](SETUP_PHONE_AND_INTERNET.md).

### Making the server public
1. Expose port `5555` with a tunnel such as **[playit.gg](https://playit.gg)**. It gives you an address like `xyz.gl.at.ply.gg:12345`.
2. Build the downloads with that address:
   ```bash
   python tools/build_release.py xyz.gl.at.ply.gg 12345
   ```
3. Upload `dist/SecureChat-Windows.zip` and `dist/SecureChat-Android.zip` to a GitHub Release, then commit `docs/server.json`.
   The website on **GitHub Pages** (`docs/`) links to the latest release.

## Project structure

```
SecureChat/
├── server.py            # multi-threaded TCP server: accounts, friends, groups, encrypted storage
├── client.py            # Tkinter app: chats, photos, voice, stickers (Windows / Android)
├── crypto_utils.py      # DH, RSA (by hand), AES, SHA-256 / PBKDF2, signatures, Base64
├── protocol.py          # TCP framing + Diffie-Hellman encrypted channel
├── website.py           # local download website (built into server.py)
├── web/index.html       # page served by website.py
├── docs/                # public website (GitHub Pages)
├── tools/build_release.py
├── stickers/  sounds/   # sticker and voice-sticker packs
└── screenshots/
```

## Security notes

- **The server stores only ciphertext.** You can search `server_data.json` for any message or password and you won't find it.
- **Known limits** (good discussion points):
  - Textbook RSA without OAEP padding, so the math matches the lecture.
  - Diffie-Hellman isn't authenticated, so compare the key fingerprints shown in the app.
  - A forgotten password can't be recovered. This is by design: the server can't decrypt your key.

## Author

**Hussein Akil**, cryptography course project, 2026.
Released under the [MIT License](LICENSE).
