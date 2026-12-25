"""Independent vectors: hashlib only, a naive tree."""
import hashlib, json, struct
POOLS = {"sapling": (b"ZcashSAP", 27, 116), "orchard": (b"ZcashORC", 27, 148), "ironwood": (b"ZcashIRW", 32, 64)}
def h(tag, layer, pos, msg):
    return hashlib.blake2s(msg, digest_size=32, person=tag, salt=struct.pack("<II", layer, pos)).digest()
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
    group, section, notes = 8, 16, 65536 + 2 * 256 + 3
    lv = levels(tag, depth, [leaf(i, n) for i in range(notes)])
    network, block_hash, table_id = b"Regtest", bytes(range(32)), bytes(range(32, 64))
    head = b"ZRNH" + bytes([1, len(network)]) + network + b"I" + bytes([group, section])
    head += struct.pack("<I", 1234567) + block_hash + struct.pack("<Q", notes) + table_id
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
    # The frozen Ironwood vectors of common#1047. The leaf has an odd position, so it is a right child.
    l = bytes(range(64)); d = h(b"ZcashIRW", 0xFF, 0x81234567, l)
    assert d.hex() == "d6ec819be28e172447557fa3650dec9da22857147fe6bc8ec8134d65b10d2c2d"
    assert h(b"ZcashIRW", 0, 0x81234566, bytes(32) + d).hex() == (
        "95711ad8159565d79663a5ad75aca7478a5a3ff43199e6fd23eb5168a041d7ec")
    r = h(b"ZcashIRW", 0xFF, 0, l)
    for lv in range(32): r = h(b"ZcashIRW", lv, 0, r)
    assert r.hex() == "74e1cbf6dcdb41fae8043b29f7e0a32a6fb4901bfe114e2ce8cce810bb749d32"
    # The frozen roots of common#1047 for five leaves. Each field repeats one byte.
    def five(*fields):  # pairs of a field's length and what it adds to the leaf's number
        return [b"".join(bytes([i + add]) * n for n, add in fields) for i in range(1, 6)]
    assert levels(b"ZcashORC", 27, five((32, 0), (32, 1), (32, 2), (52, 3)))[27][0].hex() == (
        "c5ad5947fcf94b4968fbf3d31b98be3e770653696ef99dbeb00789dda7b4058d")
    assert levels(b"ZcashSAP", 27, five((32, 0), (32, 2), (52, 3)))[27][0].hex() == (
        "506fad05f10acbec9e45d43bf286d7f7c6cbaba4a63f4ebe3bbd85651c9d3961")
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
