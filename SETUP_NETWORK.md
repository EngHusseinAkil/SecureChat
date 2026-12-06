# Using SecureChat on several computers

SecureChat is a **desktop app for Windows**. One computer runs the server, and every computer
(including the server computer) can run the app.

## Part 1: Same Wi-Fi (in class)

1. On the server computer: `python server.py` (or **Ctrl+Shift+B** in VS Code).
2. The server prints, for example:
   `Same Wi-Fi: connect to 192.168.x.x port 5555` and `Download website: http://192.168.x.x:8080`.
3. On every other computer, open the **download website** link, download **SecureChat-Windows.zip**,
   unzip it, and double-click **"Run SecureChat"**. The server address is already filled in.
   (Or run `python client.py` and type the server IP yourself.)
4. **Windows Firewall on the server computer:** the first time, Windows asks about Python. Click **Allow**.
   If it doesn't ask and others can't connect, run this once in an **administrator** PowerShell:
   ```
   New-NetFirewallRule -DisplayName "SecureChat" -Direction Inbound -Protocol TCP -LocalPort 5555,8080,8081 -Action Allow -Profile Any
   ```

> If the university Wi-Fi blocks computers from talking to each other, use a **phone hotspot** as the
> network instead: connect the server computer and all other computers to it.

## Part 2: Over the internet (computers on different networks) with Tailscale

**Tailscale** is a free app that puts your computers on one private, encrypted network, even if they're in
different houses. You don't need any router settings.

1. Go to **tailscale.com** and sign up for free (with a Google or Microsoft account).
2. Install Tailscale on the **server computer** and sign in.
3. Install Tailscale on every other computer and sign in.
   - Everyone can sign in with **the same Tailscale account**. That's the simplest way for a demo.
   - Or, in the Tailscale admin page, use **Share** / **Invite** to add the doctor's computer.
4. Start the server. It now also prints: `Internet (Tailscale): 100.x.y.z port 5555`.
5. On every computer, open `http://100.x.y.z:8080` (the download website) or type **100.x.y.z** as the
   **Server IP** in SecureChat.

Why this is still secure: Tailscale adds one more encrypted tunnel on top. SecureChat's own security
(Diffie-Hellman tunnel + end-to-end RSA/AES) works the same either way.

## Same account on several computers
You can use your account on your laptop **and** your desktop. When you sign in on one computer, the other
one is signed out, the way WhatsApp Web works. Your chat history appears on the new computer.

## Checklist before the demo
- [ ] Server running, and its IP written down
- [ ] Firewall: Python allowed (or the rule above)
- [ ] Each person has the app (download website or `pip install -r requirements.txt` + `python client.py`)
- [ ] Each person has an account. Add each other with **+ Friend** and the 6-digit ID, then accept in **Friend requests**
- [ ] Create a group with **+ Group**
