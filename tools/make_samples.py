#!/usr/bin/env python3
"""Generate sample .torrent files (valid + bad) and bad-piece samples.

Usage:  python3 tools/make_samples.py [output_dir]   (default: samples/)

Everything is deterministic so the end-to-end test can regenerate and
verify payloads byte for byte.
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "app"))
from bencode import bencode  # noqa: E402
import bep52  # noqa: E402

PIECE_LEN = 16384

# ---------------------------------------------------------------- payloads
SINGLE_NAME = "single.bin"
SINGLE_LEN = 50000                       # 4 pieces: 3*16384 + 848
MULTI_NAME = "demo-pack"
MULTI_FILES = [("docs/readme.txt", 5000), ("data/blob.bin", 40000)]


def pattern(seed, n):
    """Deterministic pseudo-random bytes (32-byte digest blocks)."""
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(seed + ctr.to_bytes(8, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def file_bytes(relpath, n):
    return pattern(b"seedbox:" + relpath.encode("utf-8"), n)


def single_content():
    return file_bytes(SINGLE_NAME, SINGLE_LEN)


def multi_file_content(relpath):
    for p, n in MULTI_FILES:
        if p == relpath:
            return file_bytes(p, n)
    raise KeyError(relpath)


def multi_stream():
    return b"".join(file_bytes(p, n) for p, n in MULTI_FILES)


# ---------------------------------------------------------------- builders
def make_single_torrent():
    content = single_content()
    pieces = b"".join(
        hashlib.sha1(content[i:i + PIECE_LEN]).digest()
        for i in range(0, len(content), PIECE_LEN))
    info = {b"name": SINGLE_NAME.encode(), b"piece length": PIECE_LEN,
            b"length": SINGLE_LEN, b"pieces": pieces}
    return bencode({b"info": info})


def make_multi_torrent():
    stream = multi_stream()
    pieces = b"".join(
        hashlib.sha1(stream[i:i + PIECE_LEN]).digest()
        for i in range(0, len(stream), PIECE_LEN))
    files = [{b"length": n,
              b"path": [c.encode() for c in p.split("/")]}
             for p, n in MULTI_FILES]
    info = {b"name": MULTI_NAME.encode(), b"piece length": PIECE_LEN,
            b"files": files, b"pieces": pieces}
    return bencode({b"announce": b"http://tracker.example/announce",
                    b"info": info})


def _bstr(b):
    return str(len(b)).encode() + b":" + b


def _raw_torrent(info_body, prefix=b"", suffix=b""):
    """Hand-assembled torrent bytes: d4:info<info_body>e, optionally wrapped."""
    return prefix + b"d4:info" + info_body + b"e" + suffix


def _info_pair(k, vraw):
    return _bstr(k) + vraw


def _int(i):
    return b"i" + str(i).encode() + b"e"


def bad_torrents(valid_single):
    """Return {filename: bytes} of .torrent samples that must be rejected."""
    out = {}

    # 1. bad header: first byte is not 'd'
    out["bad_header.torrent"] = b"x" + valid_single[1:]
    # 1b. valid bencode but the top level is not a dictionary
    out["bad_header_not_a_dict.torrent"] = b"4:spam"

    # 2. non-canonical bencode: dictionary keys out of order
    #    ('pieces' before 'piece length' is wrong: 'piece length' < 'pieces')
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"pieces", _bstr(b"\x00" * 20))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + b"e")
    out["noncanonical_key_order.torrent"] = _raw_torrent(info)

    # 2b. non-canonical bencode: integer with a leading zero
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", b"i016384e")
            + _info_pair(b"pieces", _bstr(b"\x00" * 20))
            + b"e")
    out["noncanonical_integer.torrent"] = _raw_torrent(info)

    # 3. out-of-bounds truncation: cut off mid string
    out["truncated.torrent"] = valid_single[:-13]

    # 4. trailing bytes after the top-level value
    out["trailing_bytes.torrent"] = valid_single + b"TRAILING"

    # 5. nesting deeper than the parser limit
    out["deep_nesting.torrent"] = b"l" * 300 + b"e" * 300

    # 6. illegal paths
    def multi_with_path(comps):
        return bencode({b"info": {
            b"name": b"pack",
            b"piece length": PIECE_LEN,
            b"pieces": b"\x00" * 20,
            b"files": [{b"length": 10, b"path": comps}],
        }})
    out["illegal_path_dotdot.torrent"] = multi_with_path([b"..", b"evil"])
    out["illegal_path_empty.torrent"] = multi_with_path([b"sub", b""])
    out["illegal_path_slash.torrent"] = multi_with_path([b"a/b"])
    out["illegal_path_absolute.torrent"] = multi_with_path([b"/etc/passwd"])

    # 7. conflicting paths
    dup = bencode({b"info": {
        b"name": b"pack", b"piece length": PIECE_LEN,
        b"pieces": b"\x00" * 20,
        b"files": [{b"length": 5, b"path": [b"a", b"f"]},
                   {b"length": 5, b"path": [b"a", b"f"]}],
    }})
    out["conflicting_paths_duplicate.torrent"] = dup
    fvd = bencode({b"info": {
        b"name": b"pack", b"piece length": PIECE_LEN,
        b"pieces": b"\x00" * 40,
        b"files": [{b"length": 5, b"path": [b"a"]},
                   {b"length": 5, b"path": [b"a", b"f"]}],
    }})
    out["conflicting_paths_file_vs_dir.torrent"] = fvd

    # 8. pieces mismatch: one hash too few for the declared length
    short = b"\x00" * 20 * 3           # 3 hashes but 50000 bytes needs 4
    info = (b"d"
            + _info_pair(b"length", _int(SINGLE_LEN))
            + _info_pair(b"name", _bstr(b"t.bin"))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + _info_pair(b"pieces", _bstr(short))
            + b"e")
    out["pieces_mismatch.torrent"] = _raw_torrent(info)

    # 9. bonus semantic failures
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", _int(PIECE_LEN))
            + b"e")
    out["missing_pieces.torrent"] = _raw_torrent(info)
    info = (b"d"
            + _info_pair(b"length", _int(16))
            + _info_pair(b"name", _bstr(b"t"))
            + _info_pair(b"piece length", _int(0))
            + _info_pair(b"pieces", _bstr(b""))
            + b"e")
    out["zero_piece_length.torrent"] = _raw_torrent(info)
    return out


def bad_pieces():
    """Bad-piece set for the valid single-file torrent."""
    content = single_content()
    p0 = content[:PIECE_LEN]
    corrupt = bytearray(p0)
    corrupt[100] ^= 0xFF
    corrupt[2000] ^= 0x01
    return {
        "piece0_corrupt.bin": bytes(corrupt),   # right length, wrong SHA-1
        "piece0_short.bin": p0[:100],           # too short
        "piece0_long.bin": p0 + b"EXTRA",       # too long
    }


def bad_block_blob():
    """data/blob.bin with a 16 KiB hole zeroed out (bad blocks)."""
    blob = bytearray(multi_file_content("data/blob.bin"))
    blob[8000:24000] = b"\x00" * 16000
    return bytes(blob)


# ============================================================ BEP-52 v2 corpus
V2_PL = 16384


def _v2_file_artifacts(data, pl=V2_PL):
    root, _prs, layer = bep52.compute_file_merkle_bytes(data, pl)
    nb = bep52.block_count(len(data))
    leaves = [bep52.sha256_digest(
        data[b * bep52.BLOCK_SIZE:
             min((b + 1) * bep52.BLOCK_SIZE, len(data))])
        for b in range(nb)]
    return root, layer, leaves


def make_v2_single(pl=V2_PL):
    """Pure v2 single-file torrent for samples/valid/single.bin."""
    data = single_content()
    root, layer, _leaves = _v2_file_artifacts(data, pl)
    return bep52.build_v2_torrent(
        SINGLE_NAME, pl,
        [{"path": (SINGLE_NAME,), "length": len(data),
          "root": root, "layer": layer}])


def make_v2_multi(pl=V2_PL, wrapped=False):
    """Pure v2 multi-file torrent for the demo-pack payloads.

    Default layout is the natural file-tree form (tree keys are the paths
    inside the pack, matching the official reference creator on a dir).
    With wrapped=True the tree is rooted under the torrent name, mirroring
    the service's root-name-inclusive API paths.
    """
    files = []
    for rel, n in MULTI_FILES:
        data = multi_file_content(rel)
        root, layer, _leaves = _v2_file_artifacts(data, pl)
        comps = tuple(rel.split("/"))
        if wrapped:
            comps = (MULTI_NAME,) + comps
        files.append({"path": comps, "length": n,
                       "root": root, "layer": layer})
    return bep52.build_v2_torrent(MULTI_NAME, pl, files,
                                  announce="http://tracker.example/announce")


def v2_proof_manifest():
    """Deterministic X-Proof samples for every block of the good v2 corpus."""
    manifest = {"block_size": bep52.BLOCK_SIZE, "hash": "sha256",
                "torrents": {}}
    targets = [
        ("single-v2.torrent", SINGLE_NAME,
         [(SINGLE_NAME, single_content())], V2_PL),
        ("multi-v2.torrent", MULTI_NAME,
         [(p, multi_file_content(p)) for p, _n in MULTI_FILES], V2_PL),
        ("multi-v2-pl32k.torrent", MULTI_NAME,
         [(p, multi_file_content(p)) for p, _n in MULTI_FILES], 32768),
    ]
    for tname, tname_root, flist, pl in targets:
        tentry = {"piece_length": pl, "files": []}
        for rel, data in flist:
            root, layer, leaves = _v2_file_artifacts(data, pl)
            blocks = []
            for b in range(len(leaves)):
                blen = bep52.block_length(len(data), b)
                block = data[b * bep52.BLOCK_SIZE:
                             b * bep52.BLOCK_SIZE + blen]
                proof = bep52.build_proof(leaves, b)
                blocks.append({
                    "index": b,
                    "offset": b * bep52.BLOCK_SIZE,
                    "length": blen,
                    "leaf_sha256": hashlib.sha256(block).hexdigest(),
                    "proof_hex": proof.hex(),
                })
            tree_path = (tname_root,) if tname == "single-v2.torrent" \
                else tuple(rel.split("/"))
            tentry["files"].append({
                "path": "/".join(tree_path),
                "tree_path": list(tree_path),
                "length": len(data),
                "root": root.hex(),
                "piece_layer_hex": layer.hex(),
                "blocks": blocks,
            })
        manifest["torrents"][tname] = tentry
    return manifest


def bad_v2_torrents():
    """{filename: bytes} of pure-v2 samples that must be rejected 400."""
    out = {}
    sdata = single_content()
    sroot, slayer, sleaves = _v2_file_artifacts(sdata, V2_PL)

    def info(**kw):
        return bencode(dict(kw))

    # 1. piece length below 16 KiB / not a power of two
    out["v2_pl_too_small.torrent"] = bencode({
        b"info": {b"name": b"f.bin", b"meta version": 2,
                  b"piece length": 8192,
                  b"file tree": {b"f.bin": {b"": {b"length": 100}}}},
        b"piece layers": {}})
    out["v2_pl_not_power2.torrent"] = bencode({
        b"info": {b"name": b"f.bin", b"meta version": 2,
                  b"piece length": 20000,
                  b"file tree": {b"f.bin": {b"": {b"length": 100}}}},
        b"piece layers": {}})
    out["v2_meta_version_bad.torrent"] = bencode({
        b"info": {b"name": b"f.bin", b"meta version": 3,
                  b"piece length": V2_PL,
                  b"file tree": {b"f.bin": {b"": {b"length": 100}}}},
        b"piece layers": {}})

    # 2. mixing BEP-3 keys with file tree (hybrid)
    out["v2_mixed_v1_pieces.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"pieces": b"\x00" * 128,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN,
                            b"pieces root": sroot}}}},
        b"piece layers": {sroot: slayer}})
    out["v2_mixed_v1_length.torrent"] = bencode({
        b"info": {b"name": b"t.bin", b"meta version": 2,
                  b"piece length": V2_PL, b"length": 16,
                  b"file tree": {b"t.bin": {b"": {b"length": 16}}}},
        b"piece layers": {}})
    out["v2_mixed_v1_files.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"files": [{b"length": 10, b"path": [b"f"]}],
                  b"file tree": {b"f": {b"": {b"length": 10}}}},
        b"piece layers": {}})

    # 3. empty key coexisting with child entries; root itself a file
    out["v2_empty_key_with_children.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"f": {
                      b"": {b"length": 10},
                      b"sub": {b"": {b"length": 1}}}}},
        b"piece layers": {}})
    out["v2_root_is_file.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"": {b"length": 10}}},
        b"piece layers": {}})

    # 4. non-positive file lengths
    out["v2_zero_length_file.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"empty": {b"": {b"length": 0}}}},
        b"piece layers": {}})
    out["v2_negative_length_file.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"neg": {b"": {b"length": -5}}}},
        b"piece layers": {}})

    # 5. missing / wrong-typed piece layers
    good_v2 = make_v2_single()
    out["v2_missing_piece_layers.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN,
                            b"pieces root": sroot}}}}})
    out["v2_piece_layers_not_dict.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN}}}},
        b"piece layers": b"not-a-dict"})

    # 6. coverage: an entry for a file no larger than piece length
    z = b"\x00" * 32
    out["v2_layers_extra_small_file.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"small.txt": {
                      b"": {b"length": 100, b"pieces root": z}}}},
        b"piece layers": {z: z}})

    # 7. layer hash count wrong for the file geometry
    short_layer = b"\x11" * (32 * 3)
    short_key = bep52.root_from_piece_layer(short_layer, V2_PL)
    out["v2_layers_count_mismatch.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN}}}},
        b"piece layers": {short_key: short_layer}})

    # 8. key does not reduce from the layer hashes
    layer4 = b"".join(hashlib.sha256(b"layer-%d" % i).digest()
                      for i in range(4))
    good_key = bep52.root_from_piece_layer(layer4, V2_PL)
    bad_key = b"\x77" * 32
    out["v2_root_reduction_mismatch.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN}}}},
        b"piece layers": {bad_key: layer4}})
    assert good_key != bad_key

    # 9. file leaf pieces root disagrees with the layer key
    out["v2_pieces_root_mismatch.torrent"] = bencode({
        b"info": {b"name": SINGLE_NAME.encode(), b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {SINGLE_NAME.encode(): {
                      b"": {b"length": SINGLE_LEN,
                            b"pieces root": b"\x99" * 32}}}},
        b"piece layers": {sroot: slayer}})

    # 10. illegal tree paths
    out["v2_illegal_path_dotdot.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"..": {b"evil": {
                      b"": {b"length": 10}}}}},
        b"piece layers": {}})
    out["v2_illegal_path_slash.torrent"] = bencode({
        b"info": {b"name": b"pack", b"meta version": 2,
                  b"piece length": V2_PL,
                  b"file tree": {b"a/b": {b"": {b"length": 10}}}},
        b"piece layers": {}})

    # 11. non-canonical key order inside info ('name' before 'file tree')
    info_body = (b"d"
                 + _info_pair(b"name", _bstr(b"t"))
                 + _info_pair(b"file tree",
                              bencode({b"f": {b"": {b"length": 10}}}))
                 + _info_pair(b"piece length", _int(V2_PL))
                 + b"e")
    out["v2_noncanonical_key_order.torrent"] = _raw_torrent(info_body)

    # 12. truncation / trailing bytes of a good v2
    out["v2_truncated.torrent"] = good_v2[:-24]
    out["v2_trailing_bytes.torrent"] = good_v2 + b"TRAIL"
    return out


def bad_v2_blocks_and_proofs():
    """Corrupt block + bad proof samples for the v2 block endpoint."""
    data = single_content()
    p0 = bytearray(data[:V2_PL])
    p0[100] ^= 0xFF
    p0[2000] ^= 0x01
    _root, _layer, leaves = _v2_file_artifacts(data, V2_PL)
    good_proof = bep52.build_proof(leaves, 0)
    bad_proof = bytearray(good_proof)
    bad_proof[0] ^= 0xFF  # flip first sibling byte
    return {
        "block0_corrupt.bin": bytes(p0),
        "wrong_sibling_block0.proof.hex": bad_proof.hex().encode(),
        "short_proof.hex": good_proof[:20].hex().encode(),
        "good_block0.proof.hex": good_proof.hex().encode(),
        "good_block0.bin": data[:V2_PL],
    }


# ------------------------------------------------------------------- main
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out_dir = argv[0] if argv else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "samples")
    valid = os.path.join(out_dir, "valid")
    badt = os.path.join(out_dir, "bad_torrents")
    badp = os.path.join(out_dir, "bad_pieces")
    v2dir = os.path.join(valid, "v2")
    v2proofs = os.path.join(v2dir, "proofs")
    badv2 = os.path.join(out_dir, "bad_v2")
    badv2blocks = os.path.join(badv2, "blocks")
    for d in (valid, badt, badp, v2dir, v2proofs, badv2, badv2blocks):
        os.makedirs(d, exist_ok=True)

    single_t = make_single_torrent()
    multi_t = make_multi_torrent()
    _w(os.path.join(valid, "single.torrent"), single_t)
    _w(os.path.join(valid, "multi.torrent"), multi_t)
    _w(os.path.join(valid, SINGLE_NAME), single_content())
    for rel, _n in MULTI_FILES:
        p = os.path.join(valid, MULTI_NAME, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        _w(p, multi_file_content(rel))

    for name, data in bad_torrents(single_t).items():
        _w(os.path.join(badt, name), data)
    for name, data in bad_pieces().items():
        _w(os.path.join(badp, name), data)
    _w(os.path.join(badp, "multi_blob_badblocks.bin"), bad_block_blob())

    # --- BEP-52 pure v2 good corpus + proof samples ---
    _w(os.path.join(v2dir, "single-v2.torrent"), make_v2_single(V2_PL))
    _w(os.path.join(v2dir, "multi-v2.torrent"), make_v2_multi(V2_PL))
    _w(os.path.join(v2dir, "multi-v2-pl32k.torrent"), make_v2_multi(32768))
    _w(os.path.join(v2dir, "multi-v2-wrapped.torrent"),
       make_v2_multi(V2_PL, wrapped=True))
    manifest = v2_proof_manifest()
    _w(os.path.join(v2proofs, "manifest.json"),
       json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
    # one X-Proof header file per block, named for curl/replay use
    for tname, tentry in manifest["torrents"].items():
        stem = tname.replace(".torrent", "")
        for fentry in tentry["files"]:
            safe = fentry["path"].replace("/", "__")
            for blk in fentry["blocks"]:
                pf = os.path.join(
                    v2proofs, "%s__%s__block%d.X-Proof"
                    % (stem, safe, blk["index"]))
                _w(pf, blk["proof_hex"].encode("ascii"))

    # --- bad v2 torrents + bad proof/block samples ---
    for name, data in bad_v2_torrents().items():
        _w(os.path.join(badv2, name), data)
    for name, data in bad_v2_blocks_and_proofs().items():
        _w(os.path.join(badv2blocks, name), data)

    print("samples written to %s" % os.path.abspath(out_dir))


def _w(path, data):
    with open(path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
