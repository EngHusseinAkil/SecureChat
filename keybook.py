"""
keybook.py  -  Remembers every contact's public key on THIS computer
====================================================================

Why it exists: public keys arrive through the server. If the app trusted
whatever key the server sends next to a message, a dishonest server could sign a
fake message with its own key, attach that key, and the app would say
"signature verified".

So the app works like SSH ("trust on first use"):
  - the first time we see a contact, their key is saved in known_keys.json
  - signatures are checked ONLY against the saved key
  - if the server later sends a different key, the app warns the user, stops
    sending to that contact, and does not use the new key until the user has
    compared fingerprints with the contact (by phone or in person)

The very first key still comes from the server. Comparing fingerprints is the
only way to be sure about that one.
"""

import json
import os

import crypto_utils as cu


class KeyBook:
    def __init__(self, path, my_public_key):
        """One file can hold several accounts; each is stored under its own key
        fingerprint, so it does not depend on the server's address."""
        self.path = path
        self.account = cu.key_fingerprint(my_public_key)
        self.pending = {}        # name -> different key sent by the server, not accepted
        everything = self._read()
        self.contacts = everything.get(self.account, {})   # name -> {"key": [e, n], "compared": bool}
        for name, c in self.contacts.items():
            if not cu.valid_public_key(c["key"]):
                raise ValueError(f"the saved key of {name} is damaged")

    def _read(self):
        if not os.path.exists(self.path):
            return {}
        # a damaged file raises an error on purpose: starting again with an empty
        # list would silently trust whatever keys the server sends next
        with open(self.path, "r", encoding="utf-8") as f:
            everything = json.load(f)
        if not isinstance(everything, dict):
            raise ValueError("wrong file format")
        return everything

    def _save(self):
        everything = self._read()       # another window may have saved a different account
        everything[self.account] = self.contacts
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(everything, f, indent=1)
        os.replace(tmp, self.path)

    def see(self, name, key):
        """The server says `key` belongs to `name`.
        Returns "new", "same", "changed" or "invalid"."""
        if not cu.valid_public_key(key):
            return "invalid"
        key = tuple(key)
        saved = self.key(name)
        if saved is None:
            self.contacts[name] = {"key": list(key), "compared": False}
            self._save()
            return "new"
        if saved == key:
            self.pending.pop(name, None)
            return "same"
        self.pending[name] = key
        return "changed"

    def key(self, name):
        """The saved (trusted) key, or None."""
        c = self.contacts.get(name)
        return tuple(c["key"]) if c else None

    def is_compared(self, name):
        return bool(self.contacts.get(name, {}).get("compared"))

    def confirm(self, name, key):
        """The user compared the fingerprint of exactly this key with the contact."""
        if not cu.valid_public_key(key):
            raise ValueError("invalid public key")
        self.contacts[name] = {"key": list(key), "compared": True}
        if self.pending.get(name) == tuple(key):
            del self.pending[name]
        self._save()
