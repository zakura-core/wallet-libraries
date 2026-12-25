"""Independent vectors: hashlib only, a naive tree."""
import hashlib, json, struct
POOLS = {"sapling": (b"STS", 27, 116), "orchard": (b"STO", 27, 148), "ironwood": (b"IRW", 32, 64)}
def h(tag, layer, pos, msg):
    return hashlib.blake2s(msg, digest_size=32, person=tag + bytes([layer]) + struct.pack("<I", pos)).digest()
def leaf(i, n):  # leaf contents: the position as 4 little-endian bytes, repeated
    return (struct.pack("<I", i) * 64)[:n]
def levels(tag, depth, leaves):
    out = [[h(tag, 0xFF, i, l) for i, l in enumerate(leaves)]]
    for lv in range(depth):
        row = out[-1]
        out.append([h(tag, lv, (i * 2) << lv, b"".join(row[2*i:2*i+2])) for i in range((len(row) + 1) // 2)])
    return out
def main():
    # The three frozen vectors of common#1024.
    l = bytes(range(64)); d = h(b"IRW", 0xFF, 0x81234567, l)
    assert list(d[:4]) == [141, 13, 73, 121]
    assert list(h(b"IRW", 0, 0x81234566, d + bytes(32))[:4]) == [250, 34, 253, 125]
    r = h(b"IRW", 0xFF, 0, l)
    for lv in range(32): r = h(b"IRW", lv, 0, r)
    assert list(r[:4]) == [245, 128, 22, 216]
    # common#1008 personalizes the Orchard leaf at position 4 with b"STO\xff\x04\0\0\0".
    assert b"STO" + bytes([0xFF]) + struct.pack("<I", 4) == b"STO\xff\x04\0\0\0"
    # The frozen root of common#1043: five Orchard leaves, each filled with its number from one.
    assert levels(b"STO", 27, [bytes([i]) * 148 for i in range(1, 6)])[27][0].hex() == (
        "926108b892d76e16af4a275b9f88b619b5f2e4353ff0810395f6c537aea7ef06")
    out = {}
    # The fields of these leaves differ, so a wrong order of fields changes the hash.
    out["leaf_hashes"] = {name: {"position": 5, "contents": bytes(range(n)).hex(),
                                 "hash": h(tag, 0xFF, 5, bytes(range(n))).hex()}
                          for name, (tag, _, n) in POOLS.items()}
    for name, (tag, depth, n) in POOLS.items():
        out[name] = []
        for size in (1, 2, 3, 5, 8, 13):
            lv = levels(tag, depth, [leaf(i, n) for i in range(size)])
            out[name].append({"notes": size, "root": lv[depth][0].hex(), "section_roots_level_2": [x.hex() for x in lv[2]]})
        lv = levels(tag, depth, [leaf(i, n) for i in range(13)])
        out[name].append({"path_of": 9, "notes": 13, "siblings": [(lv[k][(9 >> k) ^ 1].hex() if (9 >> k) ^ 1 < len(lv[k]) else None) for k in range(depth)]})
    json.dump(out, open("vectors.json", "w"), indent=1)
    for k, v in out.items():
        if k != "leaf_hashes": print(k, [(e["notes"], e["root"][:16]) for e in v if "root" in e])
main()
