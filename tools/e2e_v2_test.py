#!/usr/bin/env python3
"""End-to-end test for the BEP-52 v2 upgrade and 16 KiB Merkle block API.

Spawns the real server on a scratch volume and exercises:

  * POST /torrents accepting canonical pure-v2 torrents (good corpus) and
    rejecting every bad-v2 sample with 400 + reason + offset while the
    daemon stays resident and the registry is unchanged;
  * byte-identical export / idempotent re-import of v2 torrents;
  * GET /torrents/<ih>/blocks/<b>/<path> with X-Proof: valid leaf-to-root
    sibling hex returns the exact 16 KiB block; bad/missing/short proofs
    -> 409; path conventions (tree path and root-prefixed) all resolve;
  * PUT block: length/grid mismatch and broken streams -> 400, root/proof
    mismatch -> 409, valid repair splices only that block and is confirmed;
  * POST /torrents/<ih_v1>/v2[?pl=] from a ready v1 (otherwise 409)
    synthesizes a ready v2, is idempotent, re-imports consistently, shares
    payload inodes via hardlinks (volume <= 1.2x single copy + 4 MiB);
  * block repairs on the shared upgrade do not disturb the v1 copy or a
    slow concurrent reader;
  * kill -9 + restart keeps the confirmed block state and serves proofs.

Usage: python3 tools/e2e_v2_test.py
"""

import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(ROOT, "app")
TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLS_DIR)
sys.path.insert(0, APP_DIR)

import make_samples as ms  # noqa: E402
import bep52  # noqa: E402

HOST = "127.0.0.1"
PORT = 18096
SAMPLES = os.path.join(tempfile.mkdtemp(prefix="seedbox-v2-samples-"),
                       "samples")

FAILS = []


def check(cond, msg):
    print(("%s %s" % ("ok  " if cond else "FAIL", msg)))
    if not cond:
        FAILS.append(msg)


# --------------------------------------------------------------------- http
def req(method, path, body=None, headers=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=60)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    hdrs = dict(r.getheaders())
    c.close()
    try:
        parsed = json.loads(data.decode("utf-8"))
    except Exception:
        parsed = None
    return r.status, hdrs, parsed, data


def raw_partial(path, declared_len, prefix, send_extra_header=""):
    """Promise declared_len, send prefix, then close (stream break)."""
    s = socket.create_connection((HOST, PORT), timeout=30)
    head = ("PUT %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n"
            "Connection: close\r\n%s\r\n" % (path, declared_len,
                                             send_extra_header)).encode()
    s.sendall(head + prefix)
    s.shutdown(socket.SHUT_WR)
    resp = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            resp += d
    finally:
        s.close()
    return resp


# ------------------------------------------------------------------- server
class Server:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.log = open(os.path.join(os.path.dirname(data_dir),
                                     "server-v2.log"), "ab")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(APP_DIR, "main.py"),
             "--data", self.data_dir, "--host", HOST, "--port", str(PORT)],
            stdout=self.log, stderr=self.log)
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("server exited early: %s"
                                   % self.proc.returncode)
            try:
                st, _, body, _ = req("GET", "/health")
                if st == 200 and body.get("ok"):
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("server did not come up")

    def kill9(self):
        self.proc.kill()
        self.proc.wait()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()


def inode_set(paths):
    out = {}
    for p in paths:
        st = os.stat(p)
        out[(st.st_dev, st.st_ino)] = (st.st_blocks * 512, p)
    return out


def dedup_allocated(root):
    seen = set()
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files + _dirs:
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen.add(key)
                total += st.st_blocks * 512
    return total


# -------------------------------------------------------------------- main
def main():
    ms.main([SAMPLES])
    valid = os.path.join(SAMPLES, "valid")
    v2dir = os.path.join(valid, "v2")
    badv2 = os.path.join(SAMPLES, "bad_v2")
    badblocks = os.path.join(badv2, "blocks")
    manifest = json.load(open(os.path.join(v2dir, "proofs", "manifest.json")))

    single_v2 = open(os.path.join(v2dir, "single-v2.torrent"), "rb").read()
    multi_v2 = open(os.path.join(v2dir, "multi-v2.torrent"), "rb").read()
    multi_v2_p32 = open(os.path.join(v2dir, "multi-v2-pl32k.torrent"),
                        "rb").read()
    wrapped_v2 = open(os.path.join(v2dir, "multi-v2-wrapped.torrent"),
                     "rb").read()
    v1_single = open(os.path.join(valid, "single.torrent"), "rb").read()
    v1_multi = open(os.path.join(valid, "multi.torrent"), "rb").read()

    single_bin = ms.single_content()
    readme = ms.multi_file_content("docs/readme.txt")
    blob = ms.multi_file_content("data/blob.bin")
    pl = ms.PIECE_LEN

    work = tempfile.mkdtemp(prefix="seedbox-v2-data-")
    data_dir = os.path.join(work, "data")
    os.makedirs(data_dir)
    srv = Server(data_dir)

    # ------------------------------------------- A: register good v2 corpus
    print("\n== A: canonical pure-v2 registration ==")
    st, _, body, _ = req("POST", "/torrents", single_v2,
                         {"Content-Type": "application/x-bittorrent"})
    check(st == 201 and body.get("created") is True,
          "good single-v2 registered (201)")
    ih_sv2 = body.get("info_hash", "")
    check(len(ih_sv2) == 64 and all(c in "0123456789abcdef" for c in ih_sv2),
          "v2 info_hash is 64 hex chars (SHA-256): %s" % ih_sv2[:16])
    check(body.get("version") == 2 and body.get("hash_algorithm") == "sha256"
          and body.get("block_size") == 16384
          and body.get("num_pieces") == 4,
          "single-v2 summary geometry (v2, 16KiB blocks, 4 pieces)")

    st, _, body2, _ = req("POST", "/torrents", multi_v2)
    check(st == 201 and body2.get("created") is True
          and body2.get("num_pieces") == 4,
          "good multi-v2 registered (4 per-file pieces)")
    ih_mv2 = body2.get("info_hash", "")

    st, _, body3, _ = req("POST", "/torrents", wrapped_v2)
    check(st == 201 and body3.get("version") == 2,
          "wrapped-layout multi-v2 registered")
    ih_wv2 = body3.get("info_hash", "")

    st, _, body4, _ = req("POST", "/torrents", multi_v2_p32)
    check(st == 201 and body4.get("piece_length") == 32768,
          "multi-v2 pl=32KiB registered (left without payload)")
    ih_mv2p32 = body4.get("info_hash", "")

    st, _, body, _ = req("POST", "/torrents", single_v2)
    check(st == 200 and body.get("created") is False
          and body.get("info_hash") == ih_sv2,
          "v2 re-import idempotent (200, same 64-hex ih)")

    st, h, _b, data = req("GET", "/torrents/%s/torrent" % ih_sv2)
    check(st == 200 and data == single_v2,
          "v2 torrent export byte-identical (same info hash)")
    st, _, body, _ = req("POST", "/torrents", data)
    check(st == 200 and body.get("created") is False,
          "re-import of exported v2 passes all checks")

    # ------------------------------------------- B: reject every bad v2
    print("\n== B: bad v2 torrents -> 400 reason + offset, resident ==")
    bad_files = sorted(f for f in os.listdir(badv2) if f.endswith(".torrent"))
    for name in bad_files:
        raw = open(os.path.join(badv2, name), "rb").read()
        st, _, body, _ = req("POST", "/torrents", raw)
        ok = (st == 400 and isinstance(body, dict)
              and isinstance(body.get("error"), str)
              and isinstance(body.get("offset"), int) and body["offset"] >= 0)
        check(ok, "reject %-42s -> %s @%s"
              % (name, (body or {}).get("error", st),
                 (body or {}).get("offset")))

    st, _, body, _ = req("GET", "/torrents")
    n_reg = len(body.get("torrents", []))
    check(st == 200 and n_reg == 4,
          "all bad v2 rejected; registry still has the 4 good v2 (%d)"
          % n_reg)
    st, _, body, _ = req("GET", "/health")
    check(st == 200 and body.get("ok"), "service still healthy after 21 bad v2")

    # ------------------------------------------- C: block proof GET
    print("\n== C: upload good v2 payloads, then GET blocks with X-Proof ==")
    # Feed the three payload-bearing direct v2 torrents through the legacy
    # file upload endpoint; full-root verification marks every block.
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/single.bin" % ih_sv2,
                         single_bin)
    check(st == 200 and body.get("root_match") is True
          and body.get("blocks_verified") == 4,
          "good single-v2 file upload verifies root + 4 blocks")
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/data/blob.bin" % ih_mv2, blob)
    check(st == 200 and body.get("root_match") is True
          and body.get("blocks_verified") == 3,
          "good multi-v2 blob upload verifies 3 blocks")
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/docs/readme.txt" % ih_mv2,
                         readme)
    check(st == 200 and body.get("root_match") is True
          and body.get("blocks_verified") == 1,
          "good multi-v2 readme upload verifies its 1 block")
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/demo-pack/data/blob.bin" % ih_wv2,
                         blob)
    check(st == 200 and body.get("root_match") is True,
          "wrapped multi-v2 blob upload via root-prefixed path")
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/demo-pack/docs/readme.txt" % ih_wv2,
                         readme)
    check(st == 200 and body.get("root_match") is True,
          "wrapped multi-v2 readme upload via root-prefixed path")

    man_single = manifest["torrents"]["single-v2.torrent"]["files"][0]
    man_multi = manifest["torrents"]["multi-v2.torrent"]
    blob_entry = next(f for f in man_multi["files"]
                      if f["path"] == "data/blob.bin")
    readme_entry = next(f for f in man_multi["files"]
                        if f["path"] == "docs/readme.txt")

    # every manifest block of the single v2
    for blk in man_single["blocks"]:
        hdr = {"X-Proof": blk["proof_hex"]}
        st, hdrs, _b, data = req(
            "GET", "/torrents/%s/blocks/%d/%s"
            % (ih_sv2, blk["index"], man_single["path"]), headers=hdr)
        expected = single_bin[blk["offset"]:blk["offset"] + blk["length"]]
        check(st == 200 and data == expected
              and hdrs.get("X-Merkle-Root") == man_single["root"]
              and hdrs.get("X-Proof-Verified") == "true",
              "single-v2 block %d proof GET -> exact %d bytes"
              % (blk["index"], blk["length"]))

    # multi v2 blocks via tree path
    for fe, payload in ((blob_entry, blob), (readme_entry, readme)):
        for blk in fe["blocks"]:
            st, _h, _b, data = req(
                "GET", "/torrents/%s/blocks/%d/%s"
                % (ih_mv2, blk["index"], fe["path"]),
                headers={"X-Proof": blk["proof_hex"]})
            expected = payload[blk["offset"]:blk["offset"] + blk["length"]]
            check(st == 200 and data == expected,
                  "multi-v2 %s block %d verified" % (fe["path"], blk["index"]))

    # root-name-prefixed path variant (v1 interface convention)
    b0 = blob_entry["blocks"][0]
    st, _h, _b, data = req(
        "GET", "/torrents/%s/blocks/0/demo-pack/data/blob.bin" % ih_mv2,
        headers={"X-Proof": b0["proof_hex"]})
    check(st == 200 and data == blob[:16384],
          "block path accepts root-name-prefixed form")
    # wrapped torrent uses wrapped tree paths directly
    st, _h, _b, data = req(
        "GET", "/torrents/%s/blocks/0/demo-pack/data/blob.bin" % ih_wv2,
        headers={"X-Proof": b0["proof_hex"]})
    check(st == 200 and data == blob[:16384],
          "wrapped v2 block path resolves")

    # proof failures
    wrong_proof = open(os.path.join(badblocks, "wrong_sibling_block0.proof.hex"),
                       "rb").read().decode().strip()
    st, _, body, _ = req("GET", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         headers={"X-Proof": wrong_proof})
    check(st == 409 and "Proof" in body.get("error", ""),
          "tampered sibling proof -> 409 (%s)" % body.get("error"))
    st, _, body, _ = req("GET", "/torrents/%s/blocks/0/single.bin" % ih_sv2)
    check(st == 409, "missing X-Proof -> 409")
    short_proof = open(os.path.join(badblocks, "short_proof.hex"),
                       "rb").read().decode().strip()
    st, _, body, _ = req("GET", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         headers={"X-Proof": short_proof})
    check(st == 409, "truncated proof depth -> 409")
    st, _, _b, _ = req("GET", "/torrents/%s/blocks/99/single.bin" % ih_sv2,
                       headers={"X-Proof": b0["proof_hex"]})
    check(st == 404, "block index out of range -> 404")
    st, _, _b, _ = req("GET", "/torrents/%s/blocks/0/no/such/file.bin"
                       % ih_sv2, headers={"X-Proof": b0["proof_hex"]})
    check(st == 404, "unknown block path -> 404")
    # the pl=32KiB sample was registered but never uploaded -> 409
    st, _, body, _ = req("GET",
                         "/torrents/%s/blocks/0/data/blob.bin" % ih_mv2p32,
                         headers={"X-Proof": b0["proof_hex"]})
    check(st == 409 and "no stored data" in body.get("error", ""),
          "registered but unuploaded v2 block -> 409 (%s)"
          % (body or {}).get("error", st))

    # ...but a proof-valid PUT can create the sparse payload block first
    # (v2 analogue of repairing before any file upload).
    p32_man = manifest["torrents"]["multi-v2-pl32k.torrent"]
    p32_blob = next(f for f in p32_man["files"]
                   if f["path"] == "data/blob.bin")
    p32_b0 = p32_blob["blocks"][0]
    st, _, body, _ = req("PUT",
                         "/torrents/%s/blocks/0/data/blob.bin" % ih_mv2p32,
                         blob[:16384],
                         headers={"X-Proof": p32_b0["proof_hex"]})
    check(st == 200 and body.get("written") is True
          and body.get("confirmed") is True,
          "block PUT before any file upload creates sparse block (200)")
    st, _h, _b, data = req("GET",
                           "/torrents/%s/blocks/0/data/blob.bin" % ih_mv2p32,
                           headers={"X-Proof": p32_b0["proof_hex"]})
    check(st == 200 and data == blob[:16384],
          "sparse-created block is readable with proof")

    # ------------------------------------------- D: block PUT repair cycle
    print("\n== D: PUT block length/root checks and repair ==")
    corrupt_full = bytearray(single_bin)
    corrupt_full[100] ^= 0xFF
    corrupt_full[2000] ^= 0x01
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/single.bin" % ih_sv2,
                         bytes(corrupt_full))
    check(st == 200 and body.get("root_match") is False
          and body.get("blocks_verified") == 3,
          "corrupt full v2 upload accepted; root mismatch, 3/4 blocks good")

    good_b0 = open(os.path.join(badblocks, "good_block0.bin"), "rb").read()
    good_p0 = open(os.path.join(badblocks, "good_block0.proof.hex"),
                   "rb").read().decode().strip()
    st, _, body, _ = req("GET", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         headers={"X-Proof": good_p0})
    check(st == 409, "corrupt stored block fails proof GET -> 409")

    st, _, body, _ = req("PUT", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         b"x" * 100)
    check(st == 400 and "length" in body.get("error", ""),
          "PUT wrong block length (wrong grid) -> 400")

    resp = raw_partial("/torrents/%s/blocks/0/single.bin" % ih_sv2,
                       16384, good_b0[:5000],
                       send_extra_header="X-Proof: %s" % good_p0)
    check(b"400" in resp.split(b"\r\n")[0],
          "PUT broken block stream -> 400")

    st, _, body, _ = req("PUT", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         good_b0, headers={"X-Proof": wrong_proof})
    check(st == 409 and "mismatch" in body.get("error", ""),
          "PUT correct length but bad root/proof -> 409")

    st, _, body, _ = req("PUT", "/torrents/%s/blocks/0/single.bin" % ih_sv2,
                         good_b0, headers={"X-Proof": good_p0})
    check(st == 200 and body.get("proof_verified") is True
          and body.get("confirmed") is True and body.get("written") is True,
          "PUT correct block + proof -> 200, block written and confirmed")

    st, hdrs, _b, data = req("GET", "/torrents/%s/blocks/0/single.bin"
                             % ih_sv2, headers={"X-Proof": good_p0})
    check(st == 200 and data == good_b0 == single_bin[:16384],
          "repaired block GET returns canonical bytes")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_sv2)
    check(body.get("verified_blocks") == 4 and body.get("blocks_complete")
          is True and body.get("complete") is True,
          "status shows all 4 blocks / pieces verified after repair")
    # the whole file now exports correctly through the legacy endpoint
    st, _, _b, data = req("GET", "/torrents/%s/files/single.bin" % ih_sv2)
    check(st == 200 and data == single_bin,
          "legacy /files export of repaired v2 matches payload")

    # ------------------------------------------- E: v1 ready fixtures
    print("\n== E: prepare ready v1 torrents ==")
    st, _, body, _ = req("POST", "/torrents", v1_single)
    check(st == 201 and body.get("num_pieces") == 4, "v1 single registered")
    ih_s = body["info_hash"]
    st, _, body, _ = req("PUT", "/torrents/%s/files/single.bin" % ih_s,
                         single_bin)
    check(st == 200 and all(p["verified"] for p in body["pieces"]),
          "v1 single fully uploaded/verified (ready)")

    st, _, body, _ = req("POST", "/torrents", v1_multi)
    check(st == 201 and body.get("num_pieces") == 3, "v1 multi registered")
    ih_m = body["info_hash"]
    st, _, _b, _ = req("PUT",
                       "/torrents/%s/files/demo-pack/docs/readme.txt" % ih_m,
                       readme)
    check(st == 200, "v1 readme uploaded")
    st, _, body, _ = req("PUT",
                         "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m,
                         blob)
    check(st == 200 and all(p["verified"] for p in body["pieces"]),
          "v1 multi fully verified after good blob upload")

    # a not-ready v1 (registered but no payload)
    tiny = ms.bencode({b"info": {
        b"name": b"tiny.bin", b"piece length": pl, b"length": 123,
        b"pieces": hashlib.sha1(b"t" * 123).digest()}})
    st, _, body, _ = req("POST", "/torrents", tiny)
    ih_tiny = body["info_hash"]
    check(st == 201, "tiny unuploaded v1 registered")

    # ------------------------------------------- F: upgrade endpoint
    print("\n== F: POST /torrents/<ih>/v2 synthesis ==")
    st, _, body, _ = req("POST", "/torrents/%s/v2" % ih_tiny)
    check(st == 409 and "not ready" in body.get("error", ""),
          "upgrade of non-ready v1 -> 409")

    st, _, body, _ = req("POST", "/torrents/%s/v2?pl=12345" % ih_s)
    check(st == 400, "invalid pl (not power of two) -> 400")
    st, _, body, _ = req("POST", "/torrents/%s/v2?pl=8192" % ih_s)
    check(st == 400 and "16384" in body.get("error", ""),
          "pl below 16 KiB -> 400")

    # Default pl (16 KiB) synthesis of the single v1 has exactly the same
    # info dictionary as the canonical single-v2 sample registered in A,
    # so the service content-addresses to it and adopts shared state.
    st, _, body, _ = req("POST", "/torrents/%s/v2" % ih_s)
    check(st == 200 and body.get("created") is False
          and body.get("info_hash") == ih_sv2
          and body.get("version") == 2
          and body.get("piece_length") == 16384
          and body.get("source_v1_info_hash") == ih_s,
          "default-pl upgrade converges on content-identical registered v2")
    st, _, body2, _ = req("POST", "/torrents/%s/v2" % ih_s)
    check(st == 200 and body2.get("created") is False
          and body2.get("info_hash") == ih_sv2,
          "repeat default /v2 is idempotent (200, same ih)")

    # pl=32 KiB changes the info -> a brand-new synthesized v2 (201) with
    # hardlinked payloads; this is the clean creation path.
    st, _, body32, _ = req("POST", "/torrents/%s/v2?pl=32768" % ih_s)
    check(st == 201 and body32.get("created") is True
          and body32.get("version") == 2
          and len(body32.get("info_hash", "")) == 64
          and body32.get("piece_length") == 32768
          and body32.get("source_v1_info_hash") == ih_s,
          "ready v1 single -> fresh synthesized v2 pl=32KiB (201)")
    ih_sv2p32 = body32["info_hash"]
    check(ih_sv2p32 != ih_s and ih_sv2p32 != ih_sv2,
          "v2 info hashes are 64-hex and distinct from the v1 ih")
    st, _, body32b, _ = req("POST", "/torrents/%s/v2?pl=32768" % ih_s)
    check(st == 200 and body32b.get("created") is False
          and body32b.get("info_hash") == ih_sv2p32,
          "repeat pl=32768 upgrade idempotent (200)")

    st, _, _h, data = req("GET", "/torrents/%s/torrent" % ih_sv2p32)
    check(st == 200 and len(data) > 0, "synthesized v2 torrent exported")
    st, _, body, _ = req("POST", "/torrents", data)
    check(st == 200 and body.get("created") is False
          and body.get("info_hash") == ih_sv2p32,
          "synthesized v2 re-imports consistently (idempotent)")
    from torrentmeta import parse_torrent
    up_meta = parse_torrent(data)
    check(up_meta.version == 2 and up_meta.total_length == len(single_bin)
          and up_meta.piece_length == 32768
          and up_meta.files[0].tree_path == ("single.bin",),
          "synthesized pl32k v2 metainfo is canonical and complete")

    # Multi: default pl converges on the registered wrapped sample (same
    # info); pl=32 KiB is a fresh wrapped synthesis with shared inodes.
    st, _, bodym0, _ = req("POST", "/torrents/%s/v2" % ih_m)
    check(st == 200 and bodym0.get("info_hash") == ih_wv2
          and bodym0.get("source_v1_info_hash") == ih_m,
          "default multi upgrade converges on registered wrapped v2")
    st, _, bodym, _ = req("POST", "/torrents/%s/v2?pl=32768" % ih_m)
    check(st == 201 and bodym.get("version") == 2
          and bodym.get("created") is True
          and bodym.get("total_length") == 45000
          and bodym.get("piece_length") == 32768,
          "ready v1 multi -> fresh synthesized v2 pl=32KiB (201)")
    ih_mv2up = bodym["info_hash"]
    st, _, bodymb, _ = req("POST", "/torrents/%s/v2?pl=32768" % ih_m)
    check(st == 200 and bodymb.get("info_hash") == ih_mv2up,
          "repeat multi pl=32768 upgrade idempotent")

    # upgrading an already-v2 ih is a 409
    st, _, body, _ = req("POST", "/torrents/%s/v2" % ih_sv2p32)
    check(st == 409, "upgrading a v2 torrent -> 409")
    # blocks endpoint on a v1 torrent is rejected cleanly
    st, _, _b, _ = req("GET", "/torrents/%s/blocks/0/single.bin" % ih_s,
                       headers={"X-Proof": good_p0})
    check(st == 400, "blocks endpoint on v1 -> 400")

    # ------------------------------------------- G: shared volume / hardlinks
    print("\n== G: shared-volume hardlink accounting ==")
    v1_s_data = os.path.join(data_dir, "torrents", ih_s, "data", "0.1")
    up32_data = os.path.join(data_dir, "torrents", ih_sv2p32, "data", "0.1")
    # v1 multi order: readme index 0, blob index 1. The re-parsed wrapped
    # v2 tree walks sorted keys: demo-pack/data/blob.bin is index 0 and
    # demo-pack/docs/readme.txt is index 1 (hardlinks follow the mapping).
    v1_m_readme = os.path.join(data_dir, "torrents", ih_m, "data", "0.1")
    v1_m_blob = os.path.join(data_dir, "torrents", ih_m, "data", "1.1")
    up_m_blob = os.path.join(data_dir, "torrents", ih_mv2up, "data", "0.1")
    up_m_readme = os.path.join(data_dir, "torrents", ih_mv2up, "data", "1.1")
    for label, a, b, want_len in (
            ("single pl32k", v1_s_data, up32_data, len(single_bin)),
            ("multi blob", v1_m_blob, up_m_blob, len(blob)),
            ("multi readme", v1_m_readme, up_m_readme, len(readme))):
        ia, ib = os.stat(a), os.stat(b)
        check((ia.st_dev, ia.st_ino) == (ib.st_dev, ib.st_ino),
              "%s v2 payload is a hardlink to the v1 inode" % label)
        check(os.path.getsize(b) == want_len,
              "%s shared file has correct length" % label)

    # physical allocation of the upgraded v1+v2 shared set (dedup inodes)
    shared_paths = [v1_s_data, up32_data,
                    v1_m_readme, v1_m_blob, up_m_blob, up_m_readme]
    shared_alloc = sum(v[0] for v in inode_set(shared_paths).values())
    budget_single = int(1.2 * (len(single_bin) + len(readme) + len(blob))) \
        + 4 * 1024 * 1024
    check(shared_alloc <= budget_single,
          "shared upgrade set occupies %d allocated bytes <= 1.2x single "
          "copy (95000)+4MiB = %d" % (shared_alloc, budget_single))

    st, _, vol, _ = req("GET", "/volume")
    check(st == 200 and vol.get("within_budget") is True,
          "/volume within budget (allocated=%d budget=%d distinct_inodes=%d)"
          % (vol.get("allocated_bytes"), vol.get("budget_bytes"),
             vol.get("distinct_inodes")))
    check(dedup_allocated(data_dir) <= vol["budget_bytes"],
          "walk-based dedup allocation agrees with /volume budget")

    # ------------------------------------------- H: blocks on upgraded v2
    print("\n== H: proof blocks on synthesized shared v2 ==")
    # single pl=32KiB upgrade uses the original v1 path 'single.bin';
    # block roots/proofs are independent of piece length
    for blk in man_single["blocks"]:
        st, _h, _b, data = req(
            "GET", "/torrents/%s/blocks/%d/single.bin" % (ih_sv2p32,
                                                            blk["index"]),
            headers={"X-Proof": blk["proof_hex"]})
        expected = single_bin[blk["offset"]:blk["offset"] + blk["length"]]
        check(st == 200 and data == expected,
              "upgraded single-v2 block %d served via original v1 path"
              % blk["index"])
    # multi upgrade paths are root-inclusive v1 paths
    for blk in blob_entry["blocks"]:
        st, _h, _b, data = req(
            "GET", "/torrents/%s/blocks/%d/demo-pack/data/blob.bin"
            % (ih_mv2up, blk["index"]),
            headers={"X-Proof": blk["proof_hex"]})
        expected = blob[blk["offset"]:blk["offset"] + blk["length"]]
        check(st == 200 and data == expected,
              "upgraded multi-v2 blob block %d served" % blk["index"])

    # a proof-valid block PUT on the shared copy is a no-op content write
    st, _, body, _ = req("PUT",
                         "/torrents/%s/blocks/0/demo-pack/data/blob.bin"
                         % ih_mv2up,
                         blob[:16384], headers={"X-Proof": b0["proof_hex"]})
    check(st == 200 and body.get("proof_verified") is True
          and body.get("written") is False,
          "block PUT on already-correct shared block reports no byte change")
    st, _, _b, data = req("GET",
                          "/torrents/%s/files/demo-pack/data/blob.bin" % ih_m)
    check(st == 200 and data == blob,
          "v1 blob export undisturbed by v2 shared block PUT")

    # ------------------------------------------- I: slow reader concurrency
    print("\n== I: slow pull vs shared block writes ==")
    result = {}

    def slow_reader():
        c = http.client.HTTPConnection(HOST, PORT, timeout=120)
        c.request("GET",
                  "/torrents/%s/files/demo-pack/data/blob.bin" % ih_mv2up)
        r = c.getresponse()
        buf = bytearray()
        while True:
            d = r.read(512)
            if not d:
                break
            buf += d
            time.sleep(0.02)
        result["status"] = r.status
        result["data"] = bytes(buf)
        result["t_end"] = time.time()
        c.close()

    t = threading.Thread(target=slow_reader)
    t0 = time.time()
    t.start()
    time.sleep(0.2)
    done = {}

    def block_writer(idx):
        be = blob_entry["blocks"][idx]
        req("PUT",
            "/torrents/%s/blocks/%d/demo-pack/data/blob.bin"
            % (ih_mv2up, idx),
            blob[be["offset"]:be["offset"] + be["length"]],
            headers={"X-Proof": be["proof_hex"]})
        done[idx] = time.time()

    wts = [threading.Thread(target=block_writer, args=(i,)) for i in range(3)]
    for w in wts:
        w.start()
    for w in wts:
        w.join()
    t.join()
    check(result.get("status") == 200 and result.get("data") == blob,
          "slow reader of shared v2 file got exact bytes")
    check(all(done[i] < result["t_end"] for i in done),
          "block repairs finished before the slow pull (not blocked)")

    # ------------------------------------------- J: restart persistence
    print("\n== J: kill -9 + restart keeps confirmed state ==")
    srv.kill9()
    srv = Server(data_dir)
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_sv2)
    check(st == 200 and body.get("verified_blocks") == 4
          and body.get("blocks_complete") is True,
          "direct v2 block confirmations survive restart")
    st, _h, _b, data = req("GET", "/torrents/%s/blocks/0/single.bin"
                           % ih_sv2, headers={"X-Proof": good_p0})
    check(st == 200 and data == single_bin[:16384],
          "repaired block still served with proof after restart")
    st, _, body, _ = req("GET", "/torrents/%s/status" % ih_sv2p32)
    check(st == 200 and body.get("complete") is True
          and body.get("verified_blocks") == 4,
          "fresh synthesized pl32k v2 comes back ready after restart")
    st, _h, _b, data = req("GET",
                           "/torrents/%s/blocks/2/demo-pack/data/blob.bin"
                           % ih_mv2up,
                           headers={"X-Proof": blob_entry["blocks"][2]["proof_hex"]})
    check(st == 200 and data == blob[2 * 16384:],
          "shared upgraded multi block proof works after restart")
    st, _, body, _ = req("GET", "/torrents")
    ihs = {t["info_hash"]: t for t in body["torrents"]}
    check(ih_sv2 in ihs and ih_sv2p32 in ihs and ih_mv2up in ihs
          and ih_wv2 in ihs and ih_s in ihs and ih_m in ihs,
          "all v1/v2 torrents reloaded from persistent volume (%d)"
          % len(ihs))
    check(len(ihs) == 9, "exactly the 4 v2 samples + 3 v1 + 2 fresh upgrades "
                         "are registered (got %d)" % len(ihs))
    check(dedup_allocated(data_dir) <=
          int(sum(t["total_length"] for t in ihs.values()) * 1.2)
          + 4 * 1024 * 1024,
          "volume still within aggregate budget after restart")

    srv.stop()
    shutil.rmtree(SAMPLES, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)

    print("\n%s" % ("ALL V2 CHECKS PASSED" if not FAILS else
                    "%d V2 CHECK(S) FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
