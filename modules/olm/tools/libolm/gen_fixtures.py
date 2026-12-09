#!/usr/bin/env python3
# Recipe for src/testdata/libolm/fixtures.json: drives the distro's libolm
# (libolm.so.3, Apache-2.0) through ctypes as a black-box oracle and records
# its pickles and messages on throwaway random keys. Run:
#   python3 -I gen_fixtures.py <out.json>
# See README.md in this directory (package, version, what is recorded).
import base64, ctypes, json, os, sys

lib = ctypes.CDLL("libolm.so.3")
PASS = b"DEFAULT_PICKLE_KEY"
for n in dir(lib):
    pass
lib.olm_error.restype = ctypes.c_size_t
lib.olm_account_last_error.restype = ctypes.c_char_p
lib.olm_session_last_error.restype = ctypes.c_char_p
ERR = lib.olm_error()

def sz(n): return ctypes.c_size_t(n)

def check(obj, r, kind):
    if r == ERR:
        f = lib.olm_account_last_error if kind == "a" else lib.olm_session_last_error
        f.restype = ctypes.c_char_p
        raise RuntimeError(f(obj).decode())
    return r

def rnd(n): return ctypes.create_string_buffer(os.urandom(n), n)

class Account:
    def __init__(self):
        lib.olm_account_size.restype = ctypes.c_size_t
        self.mem = ctypes.create_string_buffer(lib.olm_account_size())
        lib.olm_account.restype = ctypes.c_void_p
        self.p = lib.olm_account(self.mem)
        lib.olm_create_account_random_length.restype = ctypes.c_size_t
        n = lib.olm_create_account_random_length(ctypes.c_void_p(self.p))
        check(self.p, lib.olm_create_account(ctypes.c_void_p(self.p), rnd(n), sz(n)), "a")
    def call_rand(self, name, *args):
        lr = getattr(lib, name + "_random_length"); lr.restype = ctypes.c_size_t
        n = lr(ctypes.c_void_p(self.p), *args)
        f = getattr(lib, name); f.restype = ctypes.c_size_t
        check(self.p, f(ctypes.c_void_p(self.p), *args, rnd(n), sz(n)), "a")
    def otks(self, n): self.call_rand("olm_account_generate_one_time_keys", sz(n))
    def fallback(self): self.call_rand("olm_account_generate_fallback_key")
    def getjson(self, name):
        l = getattr(lib, name + "_length"); l.restype = ctypes.c_size_t
        n = l(ctypes.c_void_p(self.p))
        buf = ctypes.create_string_buffer(n)
        f = getattr(lib, name); f.restype = ctypes.c_size_t
        check(self.p, f(ctypes.c_void_p(self.p), buf, sz(n)), "a")
        return json.loads(buf.raw[:n].decode())
    def identity(self): return self.getjson("olm_account_identity_keys")
    def one_time(self): return self.getjson("olm_account_one_time_keys")["curve25519"]
    def unpub_fallback(self):
        l = lib.olm_account_unpublished_fallback_key_length; l.restype = ctypes.c_size_t
        n = l(ctypes.c_void_p(self.p)); buf = ctypes.create_string_buffer(n)
        lib.olm_account_unpublished_fallback_key.restype = ctypes.c_size_t
        check(self.p, lib.olm_account_unpublished_fallback_key(ctypes.c_void_p(self.p), buf, sz(n)), "a")
        return list(json.loads(buf.raw[:n].decode())["curve25519"].values())[0]
    def mark(self):
        lib.olm_account_mark_keys_as_published.restype = ctypes.c_size_t
        lib.olm_account_mark_keys_as_published(ctypes.c_void_p(self.p))
    def sign(self, msg):
        lib.olm_account_signature_length.restype = ctypes.c_size_t
        n = lib.olm_account_signature_length(ctypes.c_void_p(self.p))
        out = ctypes.create_string_buffer(n)
        lib.olm_account_sign.restype = ctypes.c_size_t
        check(self.p, lib.olm_account_sign(ctypes.c_void_p(self.p), msg, sz(len(msg)), out, sz(n)), "a")
        return out.raw[:n].decode()
    def pickle(self):
        lib.olm_pickle_account_length.restype = ctypes.c_size_t
        n = lib.olm_pickle_account_length(ctypes.c_void_p(self.p))
        out = ctypes.create_string_buffer(n)
        lib.olm_pickle_account.restype = ctypes.c_size_t
        check(self.p, lib.olm_pickle_account(ctypes.c_void_p(self.p), PASS, sz(len(PASS)), out, sz(n)), "a")
        return out.raw[:n].decode()
    def remove_otk(self, sess):
        lib.olm_remove_one_time_keys.restype = ctypes.c_size_t
        check(self.p, lib.olm_remove_one_time_keys(ctypes.c_void_p(self.p), ctypes.c_void_p(sess.p)), "a")

class Session:
    def __init__(self):
        lib.olm_session_size.restype = ctypes.c_size_t
        self.mem = ctypes.create_string_buffer(lib.olm_session_size())
        lib.olm_session.restype = ctypes.c_void_p
        self.p = lib.olm_session(self.mem)
    @staticmethod
    def outbound(acct, their_id, their_otk):
        s = Session()
        lib.olm_create_outbound_session_random_length.restype = ctypes.c_size_t
        n = lib.olm_create_outbound_session_random_length(ctypes.c_void_p(s.p))
        lib.olm_create_outbound_session.restype = ctypes.c_size_t
        check(s.p, lib.olm_create_outbound_session(ctypes.c_void_p(s.p), ctypes.c_void_p(acct.p),
            their_id, sz(len(their_id)), their_otk, sz(len(their_otk)), rnd(n), sz(n)), "s")
        return s
    @staticmethod
    def inbound(acct, prekey_b64):
        s = Session()
        buf = ctypes.create_string_buffer(prekey_b64, len(prekey_b64))
        lib.olm_create_inbound_session.restype = ctypes.c_size_t
        check(s.p, lib.olm_create_inbound_session(ctypes.c_void_p(s.p), ctypes.c_void_p(acct.p), buf, sz(len(prekey_b64))), "s")
        return s
    def encrypt(self, pt):
        lib.olm_encrypt_message_type.restype = ctypes.c_size_t
        t = lib.olm_encrypt_message_type(ctypes.c_void_p(self.p))
        lib.olm_encrypt_random_length.restype = ctypes.c_size_t
        rn = lib.olm_encrypt_random_length(ctypes.c_void_p(self.p))
        lib.olm_encrypt_message_length.restype = ctypes.c_size_t
        n = lib.olm_encrypt_message_length(ctypes.c_void_p(self.p), sz(len(pt)))
        out = ctypes.create_string_buffer(n)
        lib.olm_encrypt.restype = ctypes.c_size_t
        check(self.p, lib.olm_encrypt(ctypes.c_void_p(self.p), pt, sz(len(pt)), rnd(rn) if rn else None, sz(rn), out, sz(n)), "s")
        return {"type": t, "body": out.raw[:n].decode(), "pt": pt.decode()}
    def decrypt(self, m):
        body = m["body"].encode()
        b1 = ctypes.create_string_buffer(body, len(body)); b2 = ctypes.create_string_buffer(body, len(body))
        lib.olm_decrypt_max_plaintext_length.restype = ctypes.c_size_t
        mx = check(self.p, lib.olm_decrypt_max_plaintext_length(ctypes.c_void_p(self.p), sz(m["type"]), b1, sz(len(body))), "s")
        out = ctypes.create_string_buffer(mx)
        lib.olm_decrypt.restype = ctypes.c_size_t
        n = check(self.p, lib.olm_decrypt(ctypes.c_void_p(self.p), sz(m["type"]), b2, sz(len(body)), out, sz(mx)), "s")
        assert out.raw[:n].decode() == m["pt"], "plaintext mismatch"
    def sid(self):
        lib.olm_session_id_length.restype = ctypes.c_size_t
        n = lib.olm_session_id_length(ctypes.c_void_p(self.p))
        out = ctypes.create_string_buffer(n)
        lib.olm_session_id.restype = ctypes.c_size_t
        check(self.p, lib.olm_session_id(ctypes.c_void_p(self.p), out, sz(n)), "s")
        return out.raw[:n].decode()
    def pickle(self):
        lib.olm_pickle_session_length.restype = ctypes.c_size_t
        n = lib.olm_pickle_session_length(ctypes.c_void_p(self.p))
        out = ctypes.create_string_buffer(n)
        lib.olm_pickle_session.restype = ctypes.c_size_t
        check(self.p, lib.olm_pickle_session(ctypes.c_void_p(self.p), PASS, sz(len(PASS)), out, sz(n)), "s")
        return out.raw[:n].decode()

def unpad(s): return s.rstrip("=")

SIGN = b"libolm fixture signature message"
alice = Account(); alice.otks(2)
bob = Account(); bob.otks(3); bob.fallback(); bob.mark(); bob.otks(2); bob.fallback()
# bob: five one-time keys (three published, two not), two fallback keys (previous published, current not)
bob_id = bob.identity()["curve25519"].encode()
bob_otk = sorted(bob.one_time().values())[0].encode()   # an unpublished one

S = {}
# 1. alice (outbound): three pre-key messages, no reply yet -> a sender chain, no receiver chain.
sa = Session.outbound(alice, bob_id, bob_otk)
pre = [sa.encrypt(t) for t in (b"one: first pre-key", b"two", b"three")]
S["alice_sent_prekeys"] = {"pickle": sa.pickle(), "session_id": sa.sid()}
four = sa.encrypt(b"four: after the pickle")        # deterministic: the imported session must reproduce it
S["alice_sent_prekeys"]["next"] = four
# 2. bob (inbound): consumes pre-key one, decrypts all -> a receiver chain and NO sender chain.
sb = Session.inbound(bob, pre[0]["body"].encode()); bob.remove_otk(sb)
for m in pre: sb.decrypt(m)
S["bob_inbound_only"] = {"pickle": sb.pickle(), "session_id": sb.sid()}
sb.decrypt(four)
five = sa.encrypt(b"five: alice again, still pre-key")
S["bob_inbound_only"]["from_alice"] = [five]
sb.decrypt(five)
# 3. bob replies with five messages; alice gets #4 then #0 -> messages 1..3 are skipped keys.
replies = [sb.encrypt(b"r%d: bob reply" % i) for i in range(5)]
sa.decrypt(replies[4]); sa.decrypt(replies[0])
S["alice_with_skipped"] = {"pickle": sa.pickle(), "session_id": sa.sid(),
    "from_bob": [replies[1], replies[2], replies[3]]}
for m in replies[1:4]: sa.decrypt(m)
# 4. a second round trip: alice -> bob (new chain), bob -> alice (new chain)
a1 = sa.encrypt(b"six: alice after the reply"); sb.decrypt(a1)
S["bob_two_chains"] = {"pickle": sb.pickle(), "session_id": sb.sid()}
b3 = sb.encrypt(b"seven: bob, second chain")           # deterministic from the snapshot (bob has a sender chain? no: he just received) -> recorded anyway
b4 = sb.encrypt(b"eight: bob again")
S["bob_two_chains"]["later"] = [b3, b4]   # bob has no sending chain at the pickle: his reply is not reproducible
sa.decrypt(b3)
S["alice_two_chains"] = {"pickle": sa.pickle(), "session_id": sa.sid(), "from_bob": [b4]}
sa.decrypt(b4)

out = {"libolm": "3.2.16", "passphrase": PASS.decode(), "prekeys": pre, "sessions": S}
for name, acct in (("alice", alice), ("bob", bob)):
    ik = acct.identity()
    out[name + "_account"] = {
        "curve25519": ik["curve25519"], "ed25519": ik["ed25519"],
        "pickle": acct.pickle(),
        "sign": {"msg": SIGN.decode(), "sig": acct.sign(SIGN)},
        "unpublished_otks": sorted(acct.one_time().values()),
    }
out["bob_account"]["unpublished_fallback"] = bob.unpub_fallback()
out["bob_account"]["stored_otks"] = 4   # 5 generated, one consumed by the inbound session
out["alice_account"]["stored_otks"] = 2
json.dump(out, open(sys.argv[1], "w"), indent=1)
print("ok", list(S))
