"""
Security tests. They need no server, no window and no internet:

    python -m unittest discover -s tests -v
"""

import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import crypto_utils as cu  # noqa: E402
from keybook import KeyBook  # noqa: E402

ALICE_PRIV, ALICE = cu.generate_rsa_keys()
BOB_PRIV, BOB = cu.generate_rsa_keys()
EVE_PRIV, EVE = cu.generate_rsa_keys()       # Eve controls the server
PEOPLE = {"alice": ALICE, "bob": BOB}


def message(text="ok", to="bob", private=ALICE_PRIV):
    return cu.encrypt_message(text, private, PEOPLE, "alice", to)


class SignatureTests(unittest.TestCase):
    def test_normal_message(self):
        p = json.loads(json.dumps(message("مرحبا 👋")))      # as it arrives from the network
        self.assertEqual(cu.decrypt_message(p, "bob", BOB_PRIV), "مرحبا 👋")
        self.assertEqual(cu.check_signature(p, "alice", "bob", ALICE), "ok")

    def test_message_signed_with_another_key_is_rejected(self):
        forged = message("send me money", private=EVE_PRIV)
        self.assertEqual(cu.check_signature(forged, "alice", "bob", ALICE), "bad")

    def test_every_change_is_detected(self):
        for field, value in (("iv", cu.b64e(bytes(16))), ("ciphertext", cu.b64e(bytes(32))),
                             ("keys", {"bob": 5}), ("signature", 1), ("signature", "x"), ("v", 3)):
            p = copy.deepcopy(message())
            p[field] = value
            self.assertEqual(cu.check_signature(p, "alice", "bob", ALICE), "bad", field)

    def test_cannot_move_to_another_chat_or_sender(self):
        p = message()
        self.assertEqual(cu.check_signature(p, "alice", "#12345678", ALICE), "bad")
        self.assertEqual(cu.check_signature(p, "carol", "bob", ALICE), "bad")

    def test_signature_does_not_confirm_a_guess_of_the_text(self):
        p = message("ok")
        signed_hash = pow(p["signature"], ALICE[0], ALICE[1])     # what the server can compute
        guess = int.from_bytes(cu.sha256_bytes(b"ok"), "big")
        self.assertNotEqual(signed_hash, guess)

    def test_removing_the_version_never_gives_verified(self):
        p = message()
        del p["v"]
        self.assertEqual(cu.check_signature(p, "alice", "bob", ALICE), "old")

    def test_unknown_sender_is_not_verified(self):
        self.assertEqual(cu.check_signature(message(), "alice", "bob", None), "bad")

    def test_weak_public_keys_are_rejected(self):
        for key in ((1, ALICE[1]), (cu.RSA_E, 15), (cu.RSA_E, ALICE[1] + 1), None, [1], ["a", "b"]):
            self.assertFalse(cu.valid_public_key(key))
        self.assertTrue(cu.valid_public_key(list(ALICE)))


class KeyBookTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "known_keys.json")
        self.book = KeyBook(self.path, BOB)

    def test_first_key_is_saved_and_survives_a_restart(self):
        self.assertEqual(self.book.see("alice", list(ALICE)), "new")
        again = KeyBook(self.path, BOB)
        self.assertEqual(again.key("alice"), ALICE)
        self.assertFalse(again.is_compared("alice"))

    def test_server_cannot_replace_a_key(self):
        self.book.see("alice", ALICE)
        self.assertEqual(self.book.see("alice", EVE), "changed")
        self.assertEqual(self.book.key("alice"), ALICE)
        self.assertEqual(KeyBook(self.path, BOB).key("alice"), ALICE)

    def test_user_can_accept_a_new_key(self):
        self.book.see("alice", ALICE)
        self.book.see("alice", EVE)
        self.book.confirm("alice", EVE)
        self.assertEqual(self.book.key("alice"), EVE)
        self.assertTrue(self.book.is_compared("alice"))
        self.assertNotIn("alice", self.book.pending)

    def test_two_accounts_on_one_computer_stay_separate(self):
        self.book.see("alice", ALICE)
        other = KeyBook(self.path, EVE)
        self.assertIsNone(other.key("alice"))
        other.see("bob", BOB)
        self.assertEqual(KeyBook(self.path, BOB).key("alice"), ALICE)

    def test_damaged_file_is_an_error_not_an_empty_list(self):
        with open(self.path, "w") as f:
            f.write("{broken")
        with self.assertRaises(ValueError):
            KeyBook(self.path, BOB)


if __name__ == "__main__":
    unittest.main()
