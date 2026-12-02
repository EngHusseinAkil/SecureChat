# Using SecureChat on a phone and over the internet

## Part 1 – Chat from an Android phone (Pydroid 3)

The phone runs **the same `client.py`** as the laptop, with the same encryption.

1. On the phone, install **Pydroid 3 – IDE for Python 3** from the Google Play Store (free).
2. Copy these files to the phone, all into **one folder**, for example `Download/SecureChat`:
   `client.py`, `crypto_utils.py`, `protocol.py`, and the **`stickers`** and **`sounds`** folders.
   - Easiest: zip the `SecureChat` folder on the laptop, send the zip to the phone, and unzip it there.
   - Easy ways: send them to yourself on WhatsApp/Telegram/Email and save them, or use Google Drive or a USB cable.
3. Open Pydroid 3 → menu **☰** → **Pip** → type `pycryptodome` → **Install**. Wait until it finishes.
   If that fails, install `pycryptodomex` instead. The app accepts either one.
   Also install **`pillow`** the same way so you can send and see photos.
   (On the phone, the **Image** button opens a file browser: photos are usually in `DCIM/Camera` or `Pictures`.)
   For **listening** to voice messages and voice stickers, also install **`pygame`** (Pip menu).
   **Recording** voice messages from a phone probably won't work in Pydroid, because it can't use the microphone.
   Record voice messages on a laptop. The phone can still receive them, play them (with pygame) or **save** them.
4. In Pydroid 3: **folder icon → Open** → choose `client.py` in that folder.
5. Press the big yellow **▶ Run** button. The SecureChat sign-in window opens.
6. Type the **server IP** (see Part 2 or 3), port `5555`, and your username and password. Tap **Sign in**.

Tips:
- You can use the **same account** on the laptop and the phone. When you sign in on one device, the other one
  is signed out, the way WhatsApp Web works. Your chat history appears on the new device.
- If the window looks small, rotate the phone to landscape.

## Part 2 – Same Wi-Fi (in class)

1. On the server laptop: `python server.py` (or **Ctrl+Shift+B** in VS Code).
2. The server prints: `Same Wi-Fi: connect to 192.168.x.x port 5555`.
3. Every laptop and phone types that `192.168.x.x` as the **Server IP**.
4. The first time, **Windows Firewall** asks about Python. Click **Allow**, and tick *Private networks*.

> If the university Wi-Fi blocks devices from talking to each other, use a **phone hotspot** instead:
> turn on a hotspot on one phone and connect the server laptop and all other devices to it.

## Part 3 – Over the internet (devices on different networks) with Tailscale

**Tailscale** is a free app that puts your devices on one private, encrypted network, even if they're in
different houses or on mobile data. You don't need any router settings.

1. Go to **tailscale.com** and sign up for free (with a Google or Microsoft account).
2. Install Tailscale on the **server laptop** (Windows) and sign in.
3. Install **Tailscale** on every other laptop and on the **Android phone** (Play Store), and sign in.
   - Everyone can sign in with **the same Tailscale account**. That's the simplest way for a demo.
   - Or, in the Tailscale admin page, use **Share** / **Invite** to add the doctor's device.
4. Start the server. It now also prints: `Internet (Tailscale): 100.x.y.z port 5555`.
   (You can also see this IP in the Tailscale app, next to the server laptop's name.)
5. On every device, type that **100.x.y.z** address as the **Server IP** in SecureChat.

Why this is still secure: Tailscale adds one more encrypted tunnel on top. SecureChat's own security
(Diffie-Hellman tunnel + end-to-end RSA/AES) works the same either way.

## Checklist before the demo
- [ ] `pip install pycryptodome` on every laptop, and Pip → pycryptodome in Pydroid on the phone
- [ ] Server running, and its IP written down
- [ ] Firewall: Python allowed
- [ ] Each person has an account. Add each other with **+ Friend** and the 6-digit ID, then accept in **Friend requests**
- [ ] Create a group with **+ Group**
