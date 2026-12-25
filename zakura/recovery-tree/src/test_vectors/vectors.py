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
def head_and_rows():
    """The head and two rows of an Ironwood tree with one full section, two full groups and three notes."""
    tag, depth, n = POOLS["ironwood"]
    group, section, notes, full_groups = 8, 16, 65536 + 2 * 256 + 3, 256 + 2
    lv = levels(tag, depth, [leaf(i, n) for i in range(notes)])
    network, block_hash, table_id = b"Regtest", bytes(range(32)), bytes(range(32, 64))
    head = b"ZRNH" + bytes([1, len(network)]) + network + b"I" + bytes([group, section])
    head += struct.pack("<I", 1234567) + block_hash + struct.pack("<Q", notes) + table_id + struct.pack("<I", full_groups)
    head += lv[section][0] + lv[group][256] + lv[group][257] + b"".join(lv[0][notes - 3:])
    rows = []
    for g in (3, 257):
        row = b"".join(lv[0][g << group:(g + 1) << group])
        # The siblings from the group up to its section, or zeros while the section is not full.
        row += b"".join(lv[k][(g >> (k - group)) ^ 1] for k in range(group, section)) if g < 256 else bytes(8 * 32)
        assert len(row) == 8448
        rows.append({"group": g, "blake2s": hashlib.blake2s(row).hexdigest(), "upper": row[256 * 32:].hex()})
    return {"notes": notes, "height": 1234567, "block_hash": block_hash.hex(), "table_id": table_id.hex(),
            "root": lv[depth][0].hex(), "encoded": head.hex(), "rows": rows}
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
    out["head"] = head_and_rows()
    json.dump(out, open("vectors.json", "w"), indent=1)
    for k, v in out.items():
        if k not in ("leaf_hashes", "head"): print(k, [(e["notes"], e["root"][:16]) for e in v if "root" in e])
main()
