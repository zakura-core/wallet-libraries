#!/usr/bin/env python3
"""Clean-room generator of the PQ key-derivation vectors in zip1521_derivation.txt.

The script implements, from the specification text only and with the Python standard
library only:

- ZIP 32 registered key derivation: RegKD, CKDreg and derive_child_cryptovalue.
- The key derivation of the draft ZIP "Post-Quantum Transparent Key and Address
  Derivation" (zcash/zips#1521 at 9f54163eef932ee7da6e61aef33da83c72554e2b):
  m_ctx / ZipNumber' / coin_type' / account' / scope' / index'[scheme, mode],
  with K = bytes 0..40 and S = bytes 40..60 of the 64-byte cryptovalue.
- The receiver of the same draft: the single-key body 0x28 || pk || 0xba, its SHA-256
  commitment, and the PQ receiver data scheme || commitment.
- The ZIP 316 Revision 2 lookup string of that receiver: typecode 0x04, F4Jumble and
  Bech32m, with the HRPs tu, tutest and turegtest.

It imports nothing from the wallet. Before it writes a vector, it checks its ZIP 32 code
against the zcash-test-vectors registered vectors and its address code against the lookup
probe strings that Common publishes.

Bonsai key generation has no clean-room implementation here. The pk column holds the
public keys that Bonsai 0.4.0-rc.1 (crate zpq-blake2-160) generates from each vector's K,
S and mode. The script reads that column from an earlier vector file and derives the
commitment and address columns from it. The Rust test
`the_vector_public_keys_are_the_bonsai_release_keys` recomputes the column with Bonsai.

Usage:
    python3 -I zip1521_derivation.py [EARLIER_VECTORS] > zip1521_derivation.txt
    python3 -I zip1521_derivation.py zip1521_derivation.txt | diff - zip1521_derivation.txt
"""

import hashlib
import sys

ZIP_1521_HEAD = "9f54163eef932ee7da6e61aef33da83c72554e2b"
CONTEXT_STRING = b"Zcash PQ transparent keys"
# zips#1521 assigns no ZIP number yet. The wallet's placeholder stands in for it.
ZIP_NUMBER = 0xFFFE
SCHEME_BONSAI = 1
HARDENED = 1 << 31
LAST = HARDENED - 1


# ZIP 32 registered key derivation.

def blake2b_512(personal, data):
    return hashlib.blake2b(data, digest_size=64, person=personal).digest()


def ckdh(key, i, lead, tag):
    """CKDh^Registered((sk, c), i, lead, tag)."""
    sk, c = key
    assert i >= HARDENED, "CKDh takes hardened indices only"
    lead_enc = b"" if lead == 0 and tag == b"" else bytes([lead])
    out = blake2b_512(
        b"Zcash_ExpandSeed",
        c + bytes([0xAC]) + sk + i.to_bytes(4, "little") + lead_enc + tag,
    )
    return out[:32], out[32:]


def reg_kd(context, seed, zip_number):
    """RegKD(ContextString, S, ZipNumber)."""
    assert 0 < len(context) <= 252
    assert 32 <= len(seed) <= 252
    out = blake2b_512(
        b"ZIPRegistered_KD",
        bytes([len(context)]) + context + bytes([len(seed)]) + seed,
    )
    return ckdh((out[:32], out[32:]), zip_number + HARDENED, 0, b"")


def ckd_reg(key, i, tag):
    return ckdh(key, i, 0, tag)


def derive_child_cryptovalue(key, i, tag):
    left, right = ckdh(key, i, 1, tag)
    return left + right


# zcash-test-vectors test-vectors/json/zip_0032_registered.json at 113b3914c79d: context
# string, seed, ZIP number, subpath, sk, c and the full-width cryptovalue of the last
# subpath element taken from its parent.
ZIP32_REGISTERED_VECTORS = [
    (
        "5a63617368207465737420766563746f7273",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        1,
        [],
        "53a71507e6dfda588bc1e138c2657c9269e55f5d9b99e3887c134008193a2f47",
        "08bb26aae21d4efdc3249b9557fcd9131e8b9827241d9f61d0d774bb4fed3de6",
        None,
    ),
    (
        "5a63617368207465737420766563746f7273",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        1,
        [(2147483650, "7472616e7320726967687473206172652068756d616e20726967687473")],
        "02dc25cc40310eed08b028e07fae9adbee2fbe56a4694def0401e656dfae0211",
        "d8f9d8a1f81d1b5d5506b5ff942d2ff3dae7a63f57d6b8c7fbe58149823cc6ec",
        "255d75b5f97dd880a14460ab0a28938e7ba497ceb1457fff2992e9015a8403f8"
        "c08112b7a94cf539c21c9da7ee99897be9476b6813532ee22c8947d753b72bdf",
    ),
    (
        "5a63617368207465737420766563746f7273",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        1,
        [
            (2147483650, "7472616e7320726967687473206172652068756d616e20726967687473"),
            (2147483651, ""),
        ],
        "a127db66628b256e5b664d54050c1e6b028963aea22b04d1bc6f48123674ed82",
        "340084033605edca11463ffec56bf0cac425c410e953628671cec6a6514c32a8",
        "7f853eef001b1bc5a1a5e67f5dfd0e90427596d4842f5b10a111e97c4073203c"
        "edf6b80a85145e5061acd29bc5a4e349b14f8557a7033e23b066b7ce2409d973",
    ),
]


def check_zip32():
    for context, seed, zip_number, subpath, sk, c, full_width in ZIP32_REGISTERED_VECTORS:
        key = reg_kd(bytes.fromhex(context), bytes.fromhex(seed), zip_number)
        parent = key
        for i, tag in subpath:
            parent = key
            key = ckd_reg(key, i, bytes.fromhex(tag))
        assert key == (bytes.fromhex(sk), bytes.fromhex(c)), "ZIP 32 registered key"
        if full_width is not None:
            i, tag = subpath[-1]
            value = derive_child_cryptovalue(parent, i, bytes.fromhex(tag))
            assert value.hex() == full_width, "ZIP 32 full-width cryptovalue"


# zips#1521 "Key derivation".

COIN_TYPE = {"main": 133, "test": 1, "regtest": 1}


def derive_k_s(seed, network, account, scope, index, mode):
    """Steps 1 to 7 of zips#1521 "Key derivation". Returns (K, S)."""
    assert 0 <= account < HARDENED and 0 <= index < HARDENED
    assert scope in (0, 1) and mode in (0, 1)
    key = reg_kd(CONTEXT_STRING, seed, ZIP_NUMBER)
    key = ckd_reg(key, COIN_TYPE[network] + HARDENED, b"")
    key = ckd_reg(key, account + HARDENED, b"")
    key = ckd_reg(key, scope + HARDENED, b"")
    value = derive_child_cryptovalue(key, index + HARDENED, bytes([SCHEME_BONSAI, mode]))
    return value[:40], value[40:60]


# zips#1521 "Receiver derivation" and the ZIP 316 Revision 2 lookup string.

def commitment(public_key):
    assert len(public_key) == 40
    return hashlib.sha256(bytes([0x28]) + public_key + bytes([0xBA])).digest()


def f4jumble(message):
    """F4Jumble from ZIP 316."""
    ell_h = 64
    ell_l = min(ell_h, len(message) // 2)
    ell_r = len(message) - ell_l
    assert 48 <= len(message)

    def h(i, u):
        return hashlib.blake2b(
            u, digest_size=ell_l, person=b"UA_F4Jumble_H" + bytes([i, 0, 0])
        ).digest()

    def g(i, u):
        out = b""
        j = 0
        while len(out) < ell_r:
            out += hashlib.blake2b(
                u, digest_size=64, person=b"UA_F4Jumble_G" + bytes([i]) + j.to_bytes(2, "little")
            ).digest()
            j += 1
        return out[:ell_r]

    def xor(x, y):
        return bytes(p ^ q for p, q in zip(x, y))

    a, b = message[:ell_l], message[ell_l:]
    x = xor(b, g(0, a))
    y = xor(a, h(0, x))
    d = xor(x, g(1, y))
    c = xor(y, h(1, d))
    return c + d


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3


def bech32_polymod(values):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if (top >> i) & 1 else 0
    return chk


def bech32m_encode(hrp, data):
    groups = []
    acc = bits = 0
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            groups.append((acc >> bits) & 31)
    if bits:
        groups.append((acc << (5 - bits)) & 31)
    expanded = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = bech32_polymod(expanded + groups + [0] * 6) ^ BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in groups + checksum)


LOOKUP_HRP = {"main": "tu", "test": "tutest", "regtest": "turegtest"}
PQ_TYPECODE = 0x04


def lookup_string(network, scheme, commitment_bytes):
    """The Revision 2 Unified Address whose only item is the PQ receiver."""
    hrp = LOOKUP_HRP[network]
    data = bytes([scheme]) + commitment_bytes
    item = bytes([PQ_TYPECODE, len(data)]) + data
    padding = hrp.encode() + bytes(16 - len(hrp))
    return bech32m_encode(hrp, f4jumble(item + padding))


# Common's pq_ua_lookup_vectors.json (zakura-address 7.0.0-alpha.5), which an independent
# encoder wrote: the probe strings for the zero commitment, and case pq_only.
LOOKUP_VECTORS = [
    ("main", bytes(32), "tu1jkjhp9mzx0r5t78qpljzgr3s20uyhzdhnthx9mq9xh872zk30fds4tne43ftp89ac3z5cw2yxllvq27pnv7q9kax"),
    ("test", bytes(32), "tutest199edqd0q0786fezs2gwwlq5f454jg9cvufydyragzvfppq4qvmtz8063vezrc23g6xmv76mrj85u3pwgwcju8arl"),
    ("regtest", bytes(32), "turegtest13eze2anze3pvcsz2ck90h5j9kglaymsea54vfq336zr7zzmfdwxk64k96hz7m5u5ya3ez4yryg07k86uqgrfkxgf"),
    ("main", bytes(range(0x20, 0x40)), "tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwezxzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58"),
]


def check_lookup():
    for network, commitment_bytes, expected in LOOKUP_VECTORS:
        assert lookup_string(network, SCHEME_BONSAI, commitment_bytes) == expected, network


# The vector origins.

ACCOUNT = 0x01020304
INDEX = 0x12345678
MODE_NAME = {0: "regular", 1: "high-volume"}
SCOPE_NAME = {0: "external", 1: "internal"}


def seed_bytes(spec):
    kind, length = spec.split(":")
    if kind == "ascending":
        return bytes(i % 256 for i in range(int(length)))
    if kind == "fortytwo":
        return bytes([42]) * int(length)
    raise ValueError(spec)


def origins():
    """(label, network, account, scope, index, mode, seed spec) of every vector."""
    for network in ("main", "test", "regtest"):
        for mode in (0, 1):
            for scope in (0, 1):
                label = f"{network}-{MODE_NAME[mode]}-{SCOPE_NAME[scope]}"
                yield label, network, ACCOUNT, scope, INDEX, mode, "ascending:32"
    for scope in (0, 1):
        label = f"regtest-regular-{SCOPE_NAME[scope]}-last"
        yield label, "regtest", LAST, scope, LAST, 0, "ascending:252"
    # The seed, account and network of the SQLite wallet fixture: external key 0 and the
    # internal window [0, W_internal) with W_internal = 5.
    yield "fixture-external-0", "regtest", 0, 0, 0, 0, "fortytwo:32"
    for index in range(5):
        yield f"fixture-internal-{index}", "regtest", 0, 1, index, 0, "fortytwo:32"


HEADER = f"""\
# PQ key-derivation vectors of zcash/zips#1521 at {ZIP_1521_HEAD}.
# Generated by zip1521_derivation.py, a clean-room implementation of ZIP 32 registered
# derivation and of the draft's path m_ctx / ZipNumber' / coin_type' / account' / scope' /
# index'[scheme, mode]. Context string "Zcash PQ transparent keys". The draft assigns no
# ZIP number, so these vectors use the wallet's placeholder 0xFFFE. They change when the
# number is assigned. The tag holds no version byte.
#
# Seeds: ascending:N is the bytes 0, 1, 2, ... of length N; fortytwo:32 is 32 bytes of 42.
# K is the 40-byte secret and S the 20-byte public seed.
# pk is the public key that Bonsai 0.4.0-rc.1 generates from K, S and the mode: a pin of
# that release, not a clean-room value.
# commitment is SHA-256(0x28 || pk || 0xba); address is the Revision 2 lookup string of
# the receiver 0x01 || commitment.
#
# label network account scope index mode seed K S pk commitment address
"""


def read_public_keys(path):
    keys = {}
    with open(path) as vectors:
        for line in vectors:
            if line.startswith("#") or not line.strip():
                continue
            fields = line.split()
            if fields[9] != "-":
                keys[fields[0]] = bytes.fromhex(fields[9])
    return keys


def main(argv):
    check_zip32()
    check_lookup()
    public_keys = read_public_keys(argv[1]) if len(argv) > 1 else {}
    out = [HEADER]
    for label, network, account, scope, index, mode, seed in origins():
        k, s = derive_k_s(seed_bytes(seed), network, account, scope, index, mode)
        pk = public_keys.get(label)
        if pk is None:
            receiver = ["-", "-", "-"]
        else:
            c = commitment(pk)
            receiver = [pk.hex(), c.hex(), lookup_string(network, SCHEME_BONSAI, c)]
        fields = [label, network, str(account), str(scope), str(index), str(mode), seed]
        out.append(" ".join(fields + [k.hex(), s.hex()] + receiver) + "\n")
    sys.stdout.write("".join(out))


if __name__ == "__main__":
    main(sys.argv)
