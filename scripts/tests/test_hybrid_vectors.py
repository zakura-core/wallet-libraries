"""Checks docs/hybrid-delivery-vectors.json against docs/hybrid-delivery.md.

This implements ML-KEM-1024, Kemeleon, the Pallas curve and ChaCha20-Poly1305 from their
specifications, and shares no code with the Rust implementation that made the vectors. It takes
variable time and is for tests only.
"""
import hashlib
import json
from pathlib import Path
import struct
import unittest

VECTORS = Path(__file__).resolve().parents[2] / "docs" / "hybrid-delivery-vectors.json"

Q = 3329
N = 256
K = 4
DU, DV = 11, 5


def blake2b(size, personal, *parts):
    return hashlib.blake2b(b"".join(parts), digest_size=size, person=personal).digest()


def discovery_hash(*parts):
    return blake2b(32, b"ZakuraIwDiscTag1", *parts)


def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def unified_address(receiver, pir_discovery=False):
    if not pir_discovery:
        return unified_item(b"zutest", receiver)
    # Only this kind of address has a byte of flags, after the scheme. None is defined.
    return unified_item(b"zpirtest", receiver[:44] + b"\0" + receiver[44:])


def unified_item(prefix, payload):
    """Encode a single type 5 item independently of the shared ZIP 316 codec."""
    size = len(payload)
    length = bytes([size]) if size < 253 else b"\xfd" + struct.pack("<H", size)
    item = b"\x05" + length + payload
    padded = item + prefix.ljust(16, b"\0")

    # F4Jumble splits short messages in half, with at most 64 bytes on the left.
    left_size = min(64, len(padded) // 2)
    left, right = padded[:left_size], padded[left_size:]
    for turn in range(2):
        mask = bytearray()
        for block in range((len(right) + 63) // 64):
            domain = b"UA_F4Jumble_G" + struct.pack("<BH", turn, block)
            mask.extend(blake2b(64, domain, left))
        right = bytes(a ^ b for a, b in zip(right, mask))
        mask = blake2b(left_size, b"UA_F4Jumble_H" + bytes([turn]), right)
        left = bytes(a ^ b for a, b in zip(left, mask))

    # Bech32m, with the final group padded with zero bits.
    bits = "".join(f"{byte:08b}" for byte in left + right)
    data = [int(bits[i:i+5].ljust(5, "0"), 2) for i in range(0, len(bits), 5)]
    expanded = [c >> 5 for c in prefix] + [0] + [c & 31 for c in prefix]
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    check = 1
    for value in expanded + data + [0] * 6:
        top = check >> 25
        check = ((check & 0x1FFFFFF) << 5) ^ value
        for bit, generator in enumerate(generators):
            if top & (1 << bit):
                check ^= generator
    check ^= 0x2BC830A3
    data.extend((check >> shift) & 31 for shift in range(25, -1, -5))
    alphabet = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    return prefix + b"1" + bytes(alphabet[value] for value in data)


# ML-KEM-1024, FIPS 203.


def bit_reversed(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, bit_reversed(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bit_reversed(i) + 1, Q) for i in range(128)]


def ntt(f):
    f, i, size = list(f), 1, 128
    while size >= 2:
        for start in range(0, N, 2 * size):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + size):
                t = zeta * f[j + size] % Q
                f[j], f[j + size] = (f[j] + t) % Q, (f[j] - t) % Q
        size //= 2
    return f


def ntt_inverse(f):
    f, i, size = list(f), 127, 2
    while size <= 128:
        for start in range(0, N, 2 * size):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + size):
                t = f[j]
                f[j], f[j + size] = (t + f[j + size]) % Q, zeta * (f[j + size] - t) % Q
        size *= 2
    return [x * 3303 % Q for x in f]


def multiply(f, g):
    h = []
    for i in range(128):
        a, b, c, d = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h += [(a * c + b * d * GAMMAS[i]) % Q, (a * d + b * c) % Q]
    return h


def add(*polynomials):
    return [sum(x) % Q for x in zip(*polynomials)]


def dot(row, column):
    return add(*(multiply(f, g) for f, g in zip(row, column)))


def pack(bits, f):
    return sum(x << (bits * i) for i, x in enumerate(f)).to_bytes(32 * bits, "little")


def unpack(bits, data):
    whole = int.from_bytes(data, "little")
    return [whole >> (bits * i) & ((1 << bits) - 1) for i in range(N)]


def compress(bits, x):
    return ((x << bits) * 2 + Q) // (2 * Q) % (1 << bits)


def decompress(bits, y):
    return (y * Q * 2 + (1 << bits)) >> (bits + 1)


def sample_uniform(seed):
    data, f = hashlib.shake_128(seed).digest(1344), []
    for a, b, c in zip(*[iter(data)] * 3):
        f += [x for x in (a | (b & 15) << 8, b >> 4 | c << 4) if x < Q]
    assert len(f) >= N
    return f[:N]


def sample_small(seed, counter):
    data = int.from_bytes(hashlib.shake_256(seed + bytes([counter])).digest(128), "little")
    bits = [data >> i & 1 for i in range(4 * N)]
    return [(sum(bits[4 * i:4 * i + 2]) - sum(bits[4 * i + 2:4 * i + 4])) % Q for i in range(N)]


def matrix(rho):
    return [[sample_uniform(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def kem_keys(seed):
    d, z = seed[:32], seed[32:]
    seeds = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = seeds[:32], seeds[32:]
    s = [ntt(sample_small(sigma, i)) for i in range(K)]
    e = [ntt(sample_small(sigma, K + i)) for i in range(K)]
    t = [add(dot(row, s), error) for row, error in zip(matrix(rho), e)]
    return b"".join(pack(12, f) for f in t) + rho, (s, z)


def kem_encrypt(ek, message, coins):
    t = [unpack(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    a = matrix(ek[-32:])
    y = [ntt(sample_small(coins, i)) for i in range(K)]
    e1 = [sample_small(coins, K + i) for i in range(K)]
    e2 = sample_small(coins, 2 * K)
    u = [add(ntt_inverse(dot([a[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]
    mu = [decompress(1, bit) for bit in unpack(1, message)]
    v = add(ntt_inverse(dot(t, y)), e2, mu)
    parts = [pack(DU, [compress(DU, x) for x in f]) for f in u]
    return b"".join(parts) + pack(DV, [compress(DV, x) for x in v])


def kem_open(ek, private, ciphertext):
    s, z = private
    size = 32 * DU
    u = [[decompress(DU, y) for y in unpack(DU, ciphertext[size * i:size * (i + 1)])]
         for i in range(K)]
    v = [decompress(DV, y) for y in unpack(DV, ciphertext[size * K:])]
    noisy = ntt_inverse(dot(s, [ntt(f) for f in u]))
    message = pack(1, [compress(1, (x - y) % Q) for x, y in zip(v, noisy)])
    derived = hashlib.sha3_512(message + hashlib.sha3_256(ek).digest()).digest()
    if kem_encrypt(ek, message, derived[32:]) == ciphertext:
        return derived[:32]
    return hashlib.shake_256(z + ciphertext).digest(32)


def kemeleon_decode(encoded):
    """Read the compact vector in base q, then copy the last polynomial."""
    vector = int.from_bytes(encoded[:1498], "big") & ((1 << 11981) - 1)
    ciphertext = bytearray()
    for _ in range(K):
        polynomial = []
        for _ in range(N):
            vector, coefficient = divmod(vector, Q)
            polynomial.append(compress(DU, coefficient))
        ciphertext.extend(pack(DU, polynomial))
    return bytes(ciphertext) + encoded[1498:]


# The Pallas curve, y^2 = x^3 + 5.

P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001


def square_root(a):
    # Tonelli-Shanks. 5 is not a square modulo P.
    odd, twos = P - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    c, t, root = pow(5, odd, P), pow(a, odd, P), pow(a, (odd + 1) // 2, P)
    while t != 1:
        i, power = 0, t
        while power != 1:
            i, power = i + 1, power * power % P
        assert i < twos, "not a square"
        b = pow(c, 1 << (twos - i - 1), P)
        twos, c = i, b * b % P
        t, root = t * c % P, root * b % P
    return root


def decode_point(data):
    whole = int.from_bytes(data, "little")
    x, sign = whole & ((1 << 255) - 1), whole >> 255
    y = square_root((x**3 + 5) % P)
    return x, y if y & 1 == sign else P - y


def add_points(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] ** 2 * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope**2 - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply_point(scalar, point):
    total = None
    while scalar:
        if scalar & 1:
            total = add_points(total, point)
        point, scalar = add_points(point, point), scalar >> 1
    return total


def encode_point(point):
    return (point[0] | (point[1] & 1) << 255).to_bytes(32, "little")


# ChaCha20-Poly1305, RFC 8439, with a zero nonce and no associated data.


def chacha_block(key, counter):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), counter]
    state += [0, 0, 0]
    x = list(state)

    def turn(a, b, c, d):
        for a, b, d, bits in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            x[a] = (x[a] + x[b]) & 0xFFFFFFFF
            mixed = x[d] ^ x[a]
            x[d] = (mixed << bits | mixed >> (32 - bits)) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            turn(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            turn(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(x, state)))


def open_sealed(key, sealed):
    body, tag = sealed[:-16], sealed[-16:]
    once = chacha_block(key, 0)
    r = int.from_bytes(once[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    data = body + bytes(-len(body) % 16) + struct.pack("<QQ", 0, len(body))
    total = 0
    for i in range(0, len(data), 16):
        total = (total + int.from_bytes(data[i:i + 16] + b"\1", "little")) * r % (2**130 - 5)
    total = (total + int.from_bytes(once[16:32], "little")) % 2**128
    if total.to_bytes(16, "little") != tag:
        return None
    blocks = range(0, len(body), 64)
    stream = b"".join(chacha_block(key, 1 + i // 64) for i in blocks)
    return bytes(a ^ b for a, b in zip(body, stream))


# The formulas of docs/hybrid-delivery.md.

CONTEXT = b"ironwood-joinsplit-hybrid-mlkem1024-kemeleon-poc1"
DISCOVERY = b"zcash/ironwood/discovery/v1/"


def sequence_tag(name, genesis, secret, counter, cmx):
    parts = genesis, secret, struct.pack("<Q", counter)
    lookup = discovery_hash(DISCOVERY + name + b"\0", *parts)
    bind = discovery_hash(DISCOVERY + name + b"-bind\0", *parts, cmx)
    return lookup[:16] + bind[:16]


class Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def decode(value):
            if isinstance(value, dict):
                return {key: decode(item) for key, item in value.items()}
            if isinstance(value, list):
                return [decode(item) for item in value]
            is_text = isinstance(value, str)
            return bytes.fromhex(value) if is_text else value

        cls.all = decode(json.loads(VECTORS.read_text()))

    def test_unknown_scheme_addresses(self):
        first = self.all["accounts"][0]["addresses"][0]
        ek, _ = kem_keys(first["kem_seed"])
        for case in self.all["unknown_schemes"]:
            with self.subTest(scheme=case["scheme"]):
                self.assertNotEqual(case["scheme"], 0)
                raw = first["ironwood"] + bytes([case["scheme"]]) + ek[:case["data_len"]]
                self.assertEqual(sha256(raw), case["raw_sha256"])
                self.assertEqual(sha256(unified_address(raw)), case["text_sha256"])

    def test_key_schedule_and_addresses(self):
        for account in self.all["accounts"]:
            root = blake2b(32, b"ZakuraIwHybRoot1", account["payment_viewing_key"])
            self.assertEqual(root, account["root"])
            external = blake2b(32, b"ZakuraIwHybExt01", root)
            self.assertEqual(external, account["external_root"])
            incoming = account["hybrid_ivk"]
            self.assertEqual(len(incoming), 97)
            self.assertEqual(incoming[0], 0)
            self.assertEqual(incoming[65:], external)
            encoded = unified_item(b"uvitest", incoming)
            self.assertEqual(sha256(encoded), account["uivk_text_sha256"])
            self.assertEqual(blake2b(32, b"ZakuraIwChgTagKy", root), account["change_key"])
            indices = [(a["scope"], int.from_bytes(a["index_le"], "little"))
                       for a in account["addresses"]]
            external_indices = [0, 1, 300, 2**32 - 1, 2**32, 2**64, 2**88 - 1]
            self.assertEqual(indices, [(0, j) for j in external_indices] + [(1, 0)])
            for address in account["addresses"]:
                with self.subTest(scope=address["scope"], index=address["index_le"]):
                    self.assertEqual(len(address["index_le"]), 11)
                    at = bytes([address["scope"]]) + address["index_le"]
                    branch = external if address["scope"] == 0 else root
                    seed = blake2b(64, b"ZakuraIwDivKemSd", branch, at)
                    self.assertEqual(seed, address["kem_seed"])
                    ek, _ = kem_keys(seed)
                    self.assertEqual(address["scheme"], 0)
                    raw = address["ironwood"] + bytes([address["scheme"]]) + ek
                    self.assertEqual(len(raw), 1612)
                    self.assertEqual(sha256(raw), address["raw_sha256"])
                    text = unified_address(raw)
                    self.assertEqual(sha256(text), address["text_sha256"])
                    text = unified_address(raw, pir_discovery=True)
                    self.assertTrue(text.startswith(b"zpirtest1"))
                    self.assertEqual(sha256(text), address["pir_text_sha256"])
                    genesis = self.all["genesis_hash"]
                    digest = discovery_hash(b"zcash/ironwood/registry/v1/ek\0", genesis, ek)
                    self.assertEqual(digest, address["ek_digest"])
                    first = discovery_hash(
                        DISCOVERY + b"first-contact\0", genesis, address["ironwood"], digest)
                    self.assertEqual(first, address["first_tag"])

    def test_kemeleon_decodes_every_string(self):
        for case in self.all["kemeleon"]:
            scale = case["scale"]
            encoded = bytes((i * i + 7 * i + 3) * (i // 256 + scale) & 255 for i in range(1658))
            self.assertEqual(sha256(kemeleon_decode(encoded)), case["ciphertext_sha256"])

    def test_tags(self):
        genesis = self.all["genesis_hash"]
        for name in ("channel", "change"):
            for case in self.all["tags"][name]:
                tag = sequence_tag(
                    name.encode(), genesis, case["secret"], case["counter"], case["cmx"])
                self.assertEqual(tag, case["tag"])

    def test_a_complete_output(self):
        output = self.all["output"]
        payload, epk, cmx = output["payload"], output["epk"], output["cmx"]
        self.assertEqual(len(payload), 1690)
        self.assertEqual(payload[1658:], output["tag"])
        ek, private = kem_keys(output["recipient_kem_seed"])
        ss = kem_open(ek, private, kemeleon_decode(payload[:1658]))
        self.assertEqual(ss, output["ss"])
        self.assertEqual(output["recipient_ivk"], self.all["accounts"][1]["hybrid_ivk"][33:65])
        ivk = int.from_bytes(output["recipient_ivk"], "little")
        shared = encode_point(multiply_point(ivk, decode_point(epk)))
        native = blake2b(32, b"Zcash_OrchardKDF", shared, epk)
        self.assertEqual(native, output["native_key"])

        payload_hash = blake2b(32, b"ZTxIdIrnPaylLeaf", payload)
        context_hash = blake2b(32, b"ZcashIwDlvHybCtx", CONTEXT)
        note_key = blake2b(
            32, b"ZcashIwDlvHybKDF", native, epk, ss, cmx, payload_hash, context_hash)
        self.assertEqual(note_key, output["note_key"])
        plaintext = open_sealed(note_key, output["enc_ciphertext"])
        self.assertEqual(plaintext, output["note_plaintext"])
        self.assertEqual(plaintext[0], 3)
        self.assertEqual(plaintext[1:12], output["recipient"][:11])

        # The first account sent it. Its outgoing key comes from its payment viewing key as in the
        # protocol specification: ak, nk and then rivk.
        key = self.all["accounts"][0]["payment_viewing_key"]
        expanded = blake2b(64, b"Zcash_ExpandSeed", key[64:], b"\x82", key[:64])
        self.assertEqual(expanded[32:], output["sender_ovk"])
        first = self.all["accounts"][1]["addresses"][0]
        self.assertEqual(first["ironwood"], output["recipient"])

        ock = blake2b(32, b"Zcash_IrnJSplOck", output["sender_ovk"], output["rho"], cmx, epk)
        hybrid_ock = blake2b(32, b"ZcashIwDlvHybOck", ock, payload_hash, context_hash)
        self.assertEqual(hybrid_ock, output["hybrid_ock"])
        opened = open_sealed(hybrid_ock, output["out_ciphertext"])
        self.assertEqual(opened, output["recipient"][11:] + note_key)

        secret = blake2b(32, b"ZakuraIwChanSec1", note_key)
        self.assertEqual(secret, output["channel_secret"])
        self.assertIsNone(open_sealed(native, output["enc_ciphertext"]))

    def test_published_vectors_of_the_parts(self):
        # RFC 8439, section 2.3.2 without its nonce has no vector, so check the all-zero block.
        block = chacha_block(bytes(32), 0)
        self.assertEqual(block[:16].hex(), "76b8e0ada0f13d90405d6ae55386bd28")
        # A private key opens what its public key encrypts, and not a changed ciphertext.
        ek, private = kem_keys(bytes(range(64)))
        message = bytes(range(32))
        derived = hashlib.sha3_512(message + hashlib.sha3_256(ek).digest()).digest()
        ciphertext = kem_encrypt(ek, message, derived[32:])
        self.assertEqual(kem_open(ek, private, ciphertext), derived[:32])
        changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        self.assertNotEqual(kem_open(ek, private, changed), derived[:32])


if __name__ == "__main__":
    unittest.main()
