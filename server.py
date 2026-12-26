"""
server.py  -  SecureChat multi-client TCP server
=================================================

- Listens on all network cards (0.0.0.0): computers on the same
  Wi-Fi, or on the same Tailscale network over the internet, can connect.
- Every client gets its own THREAD (threading library), so many users can be
  online at the same time.
- Layer 1: Diffie-Hellman + AES-256 protects every client <-> server connection.
- Accounts: each user gets a unique 6-digit ID. Users add friends by ID
  (friend requests), create groups, and chat only with friends / group members.
- The server stores (in server_data.json):
    * a salted hash of a hash of each password (the password never arrives here)
    * each user's RSA public key and AES-encrypted RSA private key
      (encrypted with a key made from the password -> the server cannot use it)
    * all messages, but ONLY as end-to-end ciphertext -> offline users get
      their messages when they sign in. The server does not hold the keys.

Run:   python server.py              (chat port 5555, download website on port 8080)
       python server.py 6000 8081    (custom ports)
"""

import json
import os
import secrets
import select
import socket
import sys
import threading
from datetime import datetime

import crypto_utils as cu
import protocol
import website

HOST = "0.0.0.0"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5555
WEB_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_data.json")
MAX_HISTORY = 500        # messages sent to a user when they sign in
MAX_STORED = 20000       # messages kept on the server in total

data_lock = threading.RLock()   # protects `data` and `online` (many threads use them)
data = {"users": {}, "groups": {}, "messages": []}
online = {}                     # username -> SecureChannel of the user's current session


# =============================== helpers ===================================

def log(text):
    print(f"[{datetime.now():%H:%M:%S}] {text}", flush=True)


def short(value, size=40):
    value = str(value)
    return value if len(value) <= size else value[:size] + "..."


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def load_data():
    global data
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    data.setdefault("users", {})
    data.setdefault("groups", {})
    data.setdefault("messages", [])


def save_data():
    """Write to a temporary file first, then replace -> the file is never half-written."""
    with data_lock:
        tmp = DATA_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, DATA_FILE)


def valid_username(name):
    return isinstance(name, str) and 3 <= len(name) <= 20 and all(c.isalnum() or c == "_" for c in name) \
        and name.isascii()


def new_user_id():
    used = {u["id"] for u in data["users"].values()}
    while True:
        uid = str(secrets.randbelow(900000) + 100000)   # 6 digits
        if uid not in used:
            return uid


def new_group_id():
    while True:
        gid = "#" + str(secrets.randbelow(90000000) + 10000000)
        if gid not in data["groups"]:
            return gid


def user_by_id(uid):
    uid = str(uid).strip().lstrip("#")
    for name, u in data["users"].items():
        if u["id"] == uid:
            return name
    return None


def related_users(name):
    """Everyone who should see `name` go online/offline: friends + group members."""
    users = set(data["users"][name]["friends"])
    for g in data["groups"].values():
        if name in g["members"]:
            users.update(g["members"])
    users.discard(name)
    return users


# ========================= sending to clients ==============================

def push(name, obj):
    with data_lock:
        channel = online.get(name)
    if channel:
        try:
            channel.send(obj)
        except OSError:
            pass


def notice(name, text):
    push(name, {"type": "notice", "text": text})


def build_state(name):
    """Everything the client needs to draw its chat list."""
    u = data["users"][name]
    keys = {name: u["pubkey"]}
    friends = []
    for f in u["friends"]:
        fu = data["users"][f]
        friends.append({"name": f, "id": fu["id"], "online": f in online})
        keys[f] = fu["pubkey"]
    groups = []
    for gid, g in data["groups"].items():
        if name in g["members"]:
            groups.append({"gid": gid, "name": g["name"], "owner": g["owner"], "members": g["members"]})
            for m in g["members"]:
                keys[m] = data["users"][m]["pubkey"]
    return {
        "type": "state",
        "friends": friends,
        "groups": groups,
        "requests_in": [{"name": r, "id": data["users"][r]["id"]} for r in u["req_in"]],
        "requests_out": [{"name": r, "id": data["users"][r]["id"]} for r in u["req_out"]],
        "keys": keys,                                   # public keys for encryption
        "online": [n for n in keys if n in online],
    }


def push_state(names):
    for name in set(names):
        with data_lock:
            if name not in online or name not in data["users"]:
                continue
            state = build_state(name)
        push(name, state)


# ============================ accounts =====================================

def do_signup(req):
    name = str(req.get("username", "")).strip().lower()
    auth = req.get("auth")
    pubkey = req.get("pubkey")
    enc_private = req.get("enc_private")
    if not valid_username(name):
        return None, "Username: 3-20 English letters, digits or _"
    if not isinstance(auth, str) or not isinstance(pubkey, list) or not isinstance(enc_private, dict):
        return None, "Bad sign-up data"
    with data_lock:
        if name in data["users"]:
            return None, "This username is already taken"
        salt, pw_hash = cu.hash_password(auth)
        data["users"][name] = {
            "id": new_user_id(), "salt": salt, "hash": pw_hash,
            "pubkey": pubkey, "enc_private": enc_private,
            "friends": [], "req_in": [], "req_out": [], "created": now(),
        }
        save_data()
        log(f"NEW ACCOUNT '{name}' ID #{data['users'][name]['id']}  stored hash: {short(pw_hash, 24)}")
    return name, None


def do_login(req):
    name = str(req.get("username", "")).strip().lower()
    auth = req.get("auth")
    with data_lock:
        u = data["users"].get(name)
        if not u or not isinstance(auth, str) or not cu.check_password(auth, u["salt"], u["hash"]):
            return None, "Wrong username or password"
    return name, None


# ========================== client requests ================================

def handle_friend_request(me, req):
    with data_lock:
        target = user_by_id(req.get("id", ""))
        mine = data["users"][me]
        if target is None:
            return notice(me, "No user has this ID")
        if target == me:
            return notice(me, "That is your own ID")
        if target in mine["friends"]:
            return notice(me, f"{target} is already your friend")
        if target in mine["req_out"]:
            return notice(me, f"You already sent a request to {target}")
        theirs = data["users"][target]
        if target in mine["req_in"]:            # they already asked us -> become friends
            mine["req_in"].remove(target)
            theirs["req_out"].remove(me)
            mine["friends"].append(target)
            theirs["friends"].append(me)
            accepted = True
        else:
            mine["req_out"].append(target)
            theirs["req_in"].append(me)
            accepted = False
        save_data()
    if accepted:
        notice(me, f"You and {target} are now friends")
        notice(target, f"You and {me} are now friends")
    else:
        notice(me, f"Friend request sent to {target}")
        notice(target, f"New friend request from {me}")
    log(f"{me} -> friend request -> {target}")
    push_state([me, target])


def handle_friend_respond(me, req):
    other = req.get("name")
    accept = bool(req.get("accept"))
    with data_lock:
        mine = data["users"][me]
        if other not in mine["req_in"]:
            return
        mine["req_in"].remove(other)
        theirs = data["users"][other]
        if me in theirs["req_out"]:
            theirs["req_out"].remove(me)
        if accept:
            mine["friends"].append(other)
            theirs["friends"].append(me)
        save_data()
    if accept:
        notice(other, f"{me} accepted your friend request")
        log(f"{me} and {other} are now friends")
    push_state([me, other])


def handle_remove_friend(me, req):
    other = req.get("name")
    with data_lock:
        mine = data["users"][me]
        if other not in mine["friends"]:
            return
        mine["friends"].remove(other)
        data["users"][other]["friends"].remove(me)
        save_data()
    push_state([me, other])


def handle_create_group(me, req):
    name = str(req.get("name", "")).strip()
    if not 1 <= len(name) <= 30:
        return notice(me, "Group name: 1-30 characters")
    with data_lock:
        friends = data["users"][me]["friends"]
        members = [me] + [m for m in dict.fromkeys(req.get("members", [])) if m in friends]
        gid = new_group_id()
        data["groups"][gid] = {"name": name, "owner": me, "members": members, "created": now()}
        save_data()
    log(f"{me} created group '{name}' {gid} with {', '.join(members)}")
    for m in members:
        if m != me:
            notice(m, f"{me} added you to the group '{name}'")
    push_state(members)


def handle_group_add(me, req):
    gid, other = req.get("gid"), req.get("name")
    with data_lock:
        g = data["groups"].get(gid)
        if not g or me not in g["members"]:
            return
        if other not in data["users"][me]["friends"]:
            return notice(me, "You can only add your friends")
        if other in g["members"]:
            return notice(me, f"{other} is already in the group")
        g["members"].append(other)
        members = list(g["members"])
        save_data()
    notice(other, f"{me} added you to the group '{g['name']}'")
    push_state(members)


def handle_group_leave(me, req):
    gid = req.get("gid")
    with data_lock:
        g = data["groups"].get(gid)
        if not g or me not in g["members"]:
            return
        g["members"].remove(me)
        members = list(g["members"])
        if not members:
            del data["groups"][gid]
        elif g["owner"] == me:
            g["owner"] = members[0]
        save_data()
    push_state(members + [me])


def handle_message(me, req):
    to = req.get("to")
    payload = req.get("payload")
    if not isinstance(payload, dict) or not isinstance(to, str):
        return
    with data_lock:
        if to.startswith("#"):
            g = data["groups"].get(to)
            if not g or me not in g["members"]:
                return notice(me, "You are not a member of this group")
            receivers = [m for m in g["members"] if m != me]
            target = f"group '{g['name']}'"
        else:
            if to not in data["users"][me]["friends"]:
                return notice(me, f"{to} is not your friend")
            receivers = [to]
            target = to
        record = {
            "from": me, "to": to, "time": now(), "payload": payload,
            "sender_key": data["users"][me]["pubkey"],   # only used the first time a receiver sees this sender (keybook.py)
        }
        data["messages"].append(record)
        del data["messages"][:-MAX_STORED]
        save_data()
        offline = [r for r in receivers if r not in online]

    log(f"{me} -> {target} | AES ciphertext: {short(payload.get('ciphertext'))} | server CANNOT decrypt it"
        + (f" | stored for offline: {', '.join(offline)}" if offline else ""))
    for r in receivers:
        push(r, dict(record, type="msg"))


def history_for(name):
    """All stored messages this user can decrypt (their name is in the RSA key list)."""
    with data_lock:
        mine = [m for m in data["messages"] if name in m["payload"].get("keys", {})]
    return mine[-MAX_HISTORY:]


def send_history(channel, name):
    """Send the history in pieces of about 4 MB, so many images never make one huge packet."""
    chunk, size = [], 0
    for m in history_for(name):
        n = len(m["payload"].get("ciphertext", "")) + 2000
        if chunk and size + n > 4_000_000:
            channel.send({"type": "history", "messages": chunk})
            chunk, size = [], 0
        chunk.append(m)
        size += n
    channel.send({"type": "history", "messages": chunk})


HANDLERS = {
    "friend_request": handle_friend_request,
    "friend_respond": handle_friend_respond,
    "remove_friend": handle_remove_friend,
    "create_group": handle_create_group,
    "group_add": handle_group_add,
    "group_leave": handle_group_leave,
    "msg": handle_message,
}


# =========================== client thread =================================

def handle_client(sock, addr):
    username = None
    channel = None
    try:
        # 1) Diffie-Hellman handshake -> AES-256 encrypted channel
        channel = protocol.server_handshake(sock)
        log(f"{addr[0]}:{addr[1]} Diffie-Hellman done -> AES-256 encrypted channel ready")

        # 2) Sign up or sign in (inside the encrypted channel)
        first = channel.recv()
        if not first:
            return
        if first.get("type") == "signup":
            username, error = do_signup(first)
        elif first.get("type") == "login":
            username, error = do_login(first)
        else:
            return
        if error:
            channel.send({"type": "error", "text": error})
            log(f"{addr[0]} {first.get('type')} failed: {error}")
            username = None
            return

        # one session per user: signing in on a new device logs the old one out
        with data_lock:
            old = online.get(username)
            online[username] = channel
            u = data["users"][username]
            welcome = {"type": "welcome", "username": username, "id": u["id"],
                       "pubkey": u["pubkey"], "enc_private": u["enc_private"]}
        if old:
            try:
                old.send({"type": "kicked", "text": "You signed in on another device."})
            except OSError:
                pass
            old.shutdown()   # the old session's own thread will close it

        channel.send(welcome)
        send_history(channel, username)
        log(f"'{username}' signed in from {addr[0]}")
        with data_lock:
            others = related_users(username)
        push_state([username] + list(others))

        # 3) Requests from this client
        while True:
            req = channel.recv()
            if req is None or req.get("type") == "logout":
                break
            handler = HANDLERS.get(req.get("type"))
            if handler:
                handler(username, req)

    except ConnectionResetError:
        pass  # the client closed the window - normal disconnect
    except (ConnectionError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
        log(f"{addr[0]}:{addr[1]} connection error: {e}")
    finally:
        removed = False
        if username:
            with data_lock:
                if online.get(username) is channel:   # not replaced by a newer session
                    del online[username]
                    removed = True
                others = related_users(username)
        if removed:
            log(f"'{username}' signed out")
            push_state(others)
        if channel:
            channel.close()
        else:
            sock.close()


# ================================= main ====================================

def local_ip():
    """Find this computer's LAN IP (no data is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def all_ips():
    try:
        ips = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        ips = []
    return [ip for ip in ips if not ip.startswith("127.")]


def main():
    load_data()
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == "nt":
        # Windows: make sure only ONE server can use this port at a time
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_socket.bind((HOST, PORT))
    except OSError:
        print(f"Port {PORT} is already in use - is another server already running?")
        return
    server_socket.listen(50)

    # the download website (website.py) runs in its own thread on port 8080,
    # or the next free port if another program already uses 8080
    web_port = None
    for candidate in range(WEB_PORT, WEB_PORT + 10):
        if website.start_website(candidate, PORT):
            web_port = candidate
            break

    print("=" * 66)
    print("  SecureChat server is running")
    print(f"  Same Wi-Fi: connect to   {local_ip()}   port {PORT}")
    tailscale = [ip for ip in all_ips() if ip.startswith("100.")]
    if tailscale:
        print(f"  Internet (Tailscale):    {tailscale[0]}   port {PORT}")
    print(f"  This computer:           127.0.0.1   port {PORT}")
    if web_port:
        print(f"  Download website:        http://{local_ip()}:{web_port}")
        if tailscale:
            print(f"                           http://{tailscale[0]}:{web_port}  (internet)")
    else:
        print(f"  (download website not started: ports {WEB_PORT}-{WEB_PORT + 9} are busy)")
    print(f"  Accounts: {len(data['users'])}   groups: {len(data['groups'])}   "
          f"stored messages: {len(data['messages'])}")
    print("  Press Ctrl+C to stop")
    print("=" * 66, flush=True)

    try:
        while True:
            # wait up to 1 second for a new client; checking again every second
            # lets Ctrl+C stop the server on Windows
            ready, _, _ = select.select([server_socket], [], [], 1.0)
            if not ready:
                continue
            sock, addr = server_socket.accept()
            log(f"New connection from {addr[0]}:{addr[1]}")
            threading.Thread(target=handle_client, args=(sock, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
