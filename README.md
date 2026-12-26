<div align="center">

# 🔒 SecureChat

**A multi-client chat app over TCP with end-to-end encryption, built from scratch in Python.**

Text · Photos · Voice messages · Stickers · Groups · Friend requests · Offline delivery

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Crypto](https://img.shields.io/badge/crypto-DH%20%7C%20RSA%20%7C%20AES%20%7C%20SHA--256-0ea5e9)
![Platform](https://img.shields.io/badge/desktop-Windows-16a34a)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

<img src="screenshots/4_group_chat.png" width="720" alt="SecureChat group chat">

</div>

---

## About

SecureChat is a WhatsApp-style messenger I built for a **cryptography course project**. Many users on
different computers talk through one **multi-threaded TCP server**. Every message is
**end-to-end encrypted**, so the server stores and forwards them **without holding the keys to open them**.

The cryptography comes from the course: **Diffie-Hellman, RSA (implemented by hand), AES, and SHA-256**,
combined the way real secure messengers combine them.

## Features

| | |
|---|---|
| 🔐 **End-to-end encryption** | Every message, photo, voice note and sticker is encrypted with AES; the key is locked with each member's RSA key. |
| ✍️ **Digital signatures** | Each encrypted message is signed (SHA-256 + RSA) and checked with the key saved for that contact. |
| 🗝️ **Key change warning** | The app remembers every contact's key. If the server sends a different one, it warns you and stops sending. |
| 👤 **Accounts** | Create account / sign in / log out. **The password never leaves the device.** |
| 🆔 **Friends by ID** | Each user gets a 6-digit ID; send friend requests, accept or decline. |
| 👥 **Groups** | Create groups, add members, leave. |
| 🖼️ **Photos** | Auto-resized, click to open full size and save. |
| 🎙️ **Voice messages** | Record up to 60 s; picks the real microphone automatically. |
| 😀 **Stickers + voice stickers** | 16 stickers and 10 sound stickers (Ta-da!, Clap!, Boing…). |
| 📬 **Offline delivery** | Messages wait on the server (encrypted) until the friend signs in. |
| 💻 **Multi-device** | Same account on several computers; history syncs, still end-to-end encrypted. |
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
3. `SHA-256(encrypted message + sender + chat)` is **signed** with the sender's RSA private key. Signing the
   ciphertext, not the text, means the server can't test guesses of the message against the signature.
4. Bytes become text with **Base64** (encoding, not encryption).

The encrypted content is a small JSON object (`{"t":"text"|"image"|"voice"|"sticker"|"sound", ...}`),
so the type is not stored in plain text. The size of a message can still hint at it.

### 4. RSA, implemented by hand
`p`, `q` are 512-bit primes from the **Miller-Rabin** test. Then `n = p·q`, `φ = (p−1)(q−1)`, `e = 65537`,
and `d = e⁻¹ mod φ` using the **extended Euclidean algorithm**.

### 5. Whose key is it? Trust on first use
Public keys arrive through the server, so the app must not simply believe them. `keybook.py` saves a contact's
key the first time it is seen (in `known_keys.json`), and signatures are checked **only against that saved key**.
If the server later sends a different key, the app shows a warning and won't send until you accept it.
**Check key** shows the fingerprint to compare with your friend by phone or in person.

### 6. Networking and threads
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

Run the security tests with `python -m unittest discover -s tests`.

**Several computers / over the internet:** see [SETUP_NETWORK.md](SETUP_NETWORK.md).

### Making the server public
1. Expose port `5555` with a tunnel such as **[playit.gg](https://playit.gg)**. It gives you an address like `xyz.gl.at.ply.gg:12345`.
2. Build the downloads with that address:
   ```bash
   python tools/build_release.py xyz.gl.at.ply.gg 12345
   ```
3. Upload `dist/SecureChat-Windows.zip` to a GitHub Release, then commit `docs/server.json`.
   The website on **GitHub Pages** (`docs/`) links to the latest release.

## Project structure

```
SecureChat/
├── server.py            # multi-threaded TCP server: accounts, friends, groups, encrypted storage
├── client.py            # Tkinter desktop app: chats, photos, voice, stickers
├── crypto_utils.py      # DH, RSA (by hand), AES, SHA-256 / PBKDF2, signatures, Base64
├── keybook.py           # saved contact keys, key change warning
├── protocol.py          # TCP framing + Diffie-Hellman encrypted channel
├── website.py           # local download website (built into server.py)
├── web/index.html       # page served by website.py
├── docs/                # public website (GitHub Pages)
├── tools/build_release.py
├── tests/               # security tests
├── stickers/  sounds/   # sticker and voice-sticker packs
└── screenshots/
```

## Security notes

- **The server stores only ciphertext.** You can search `server_data.json` for any message or password and you won't find it.
- **Known limits** (good discussion points):
  - Textbook RSA without OAEP padding, so the math matches the lecture.
  - The first key of each contact still comes from the server. Use **Check key** to compare fingerprints.
  - Saved keys stay on one computer, so a new device has to trust and compare them again.
  - The server controls message times, the order of messages and group membership. It could also hide or repeat a message.
  - Messages sent before signature version 2 are shown as "old message - sender not verified". Their signatures
    covered the text itself, so the server could test guesses of short old messages.
  - This is a course project, not a replacement for a reviewed messenger such as Signal.
  - The client-server Diffie-Hellman exchange isn't authenticated. Someone in the middle could see usernames and
    friend lists, but not message text.
  - A forgotten password can't be recovered. This is by design: the server can't decrypt your key.

## Author

**Hussein Akil**, individual cryptography course project, 2026.
Released under the [MIT License](LICENSE).
