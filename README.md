# seedbox — persistent BEP-3 v1 + BEP-52 v2 seeding and block repair

A mirror-side service for BitTorrent packages. It accepts the original
BEP-3 v1 multi-file format and the canonical **BEP-52 pure-v2** format
(SHA-256 info hashes, 16 KiB Merkle blocks, `file tree` / `piece layers`),
can **upgrade a ready v1 torrent into a ready v2 torrent** while sharing the
same payload inodes on the volume, and repairs individual **16 KiB blocks**
behind a leaf-to-root Merkle-proof API. Standard library only (Python 3.11),
one process, stays resident on any bad input.

## Run

```sh
docker compose up --build          # serves on :8080, volume seedbox-data
# or without docker:
python3 app/main.py --data ./data --port 8080
```

## API

| Method & path | Meaning |
| --- | --- |
| `POST /torrents` | Register a `.torrent` body — strict canonical **v1 (BEP-3)** or **pure v2 (BEP-52)**. `201` created, `200` idempotent re-import (original state kept). `400 {"error","offset"}` on invalid metainfo. |
| `GET /torrents` | List registered torrents (each entry carries `"version": 1\|2`). |
| `GET /torrents/<ih>/status` | Per-piece and per-file state (chunked JSON; `?pieces=0` omits the piece list; v2 adds `?blocks=1` for the per-block bitmap and `verified_blocks`/`blocks_complete`). |
| `GET /torrents/<ih>/torrent` | Stream the stored canonical `.torrent` byte-for-byte; same `info_hash`; re-importing passes all checks and is a no-op. |
| `POST /torrents/<ih>/v2[?pl=16384]` | Synthesize a ready pure-v2 torrent from a **ready v1** torrent. `201` created / `200` idempotent repeat or content-identical convergence. Not ready (or `<ih>` is already v2) → `409`; bad `pl` → `400`. |
| `GET /torrents/<ih>/blocks/<b>/<path>` | Proof-gated block read. Header `X-Proof: <hex siblings leaf→root>`; `200` with the exact 16 KiB block (last block may be shorter) only when the proof reduces to the metainfo root; otherwise `409`. |
| `PUT /torrents/<ih>/blocks/<b>/<path>` | Repair block `<b>` (0-based). Body must be exactly the block length and `X-Proof` must verify against the root. Wrong grid length / broken stream → `400`; root/proof mismatch → `409`. Only that block range is written; the confirmation bitmap is persisted atomically. |
| `PUT /torrents/<ih>/files/<path...>` | Upload one declared file (v1 and v2). Exactly the declared length; v1 recomputes overlapping SHA-1 pieces; v2 verifies the SHA-256 Merkle root and per-piece layer nodes. |
| `GET /torrents/<ih>/files/<path...>` | Stream a file only if fully verified (`409` otherwise). Works for v2 as well once its blocks/pieces are confirmed. |
| `PUT /torrents/<ih>/pieces/<n>` / `GET .../pieces/<n>` | Original v1 piece repair/export (SHA-1). v2 torrents use `/blocks/...` instead. |
| `GET /volume` | `allocated_bytes` (du-style, **distinct inodes deduplicated** so hardlinked v1↔v2 copies count once), `apparent_bytes`, `total_length`, `budget_bytes` = 1.2×total + 4 MiB, `within_budget`, `distinct_inodes`. |
| `GET /health` | Liveness. |

### Path conventions

File/block paths are the `/`-joined path of the torrent. The original v1
interface uses the root-name-inclusive form
(`/files/demo-pack/data/blob.bin`, `/files/single.bin`). For v2 the
`file tree` path is accepted as-is (`data/blob.bin`, `single.bin`) **and**
in the root-name-prefixed form (`demo-pack/data/blob.bin`); the resolver
also accepts a unique suffix. `/status` reports both `path` and (for v2)
`tree_path`.

### `X-Proof` format

The header carries the sibling hashes on the path from the block's leaf to
the file Merkle root, concatenated in leaf-to-root order, each hash the
32-byte SHA-256 digest rendered as 64 lowercase/uppercase hex chars (the
whole header is `64 × depth` hex chars; depth is
`log2(next_pow2(ceil(length/16384)))`; a one-block file has depth 0 and an
empty proof). Contiguous hex is canonical; comma/whitespace separated or
JSON-array forms are also parsed. Directions (left/right) are derived from
the 0-based block index, exactly as in the canonical BEP-52 tree.

Example (the corpus ships ready-made header files under
`samples/valid/v2/proofs/`):

```sh
PROOF=$(cat samples/valid/v2/proofs/single-v2__single.bin__block0.X-Proof)
curl -H "X-Proof: $PROOF" \
     http://127.0.0.1:8080/torrents/<v2-ih>/blocks/0/single.bin -o block0.bin
```

## BEP-52 v2 validation (`POST /torrents`)

A v2 torrent is detected by `info["file tree"]` and must be a **pure** v2
metainfo. Every violation returns `400 {"error": ..., "offset": ...}` with
the offset of the offending bencode token (or the truncation/end offset):

* strict canonical bencode as for v1 (sorted unique keys, canonical ints and
  string lengths, depth limit, no trailing bytes);
* `meta version`, if present, must be `2`;
* `piece length` must be an integer **≥ 16384 (16 KiB) and a power of two**;
* `file tree` is a nested dictionary of UTF-8 path components with the same
  path safety rules as v1 (no empty/`.`/`..`/`/`/`\`/NUL components,
  length/depth bounds); the root must not itself be a file;
* every file leaf is `{"": {"length": N[, "pieces root": <32B>]}}` with
  **`N > 0`** (positive-length files only); the zero-length key (file
  marker) must not share its node dictionary with sibling child keys
  ("empty key with children");
* no BEP-3 keys (`pieces`, `files`, `length`) may be mixed into `info`
  (hybrid torrents are rejected);
* top-level `piece layers` (the BEP-52 location; an `info`-embedded copy is
  also tolerated) is a dict of 32-byte roots → concatenated layer hashes;
  it must contain **exactly one entry per file strictly larger than
  `piece length`** ("multi-piece files"), no extras; each value has
  `32 × ceil(length/piece_length)` bytes and its key must equal the root
  obtained by the canonical rule — leaf hashes are SHA-256 of the 16 KiB
  blocks (a short final block is hashed as-is), missing leaf hashes are
  padded with 32 zero bytes and nodes are reduced pairwise with
  `SHA-256(left || right)` ("叶补零哈希约简合根"); an optional leaf
  `pieces root` must agree with the layer key.

Rejection never touches existing state and never stops the daemon.

## v1 → v2 upgrade and shared volume

`POST /torrents/<ih_v1>/v2?pl=` first requires the v1 store to be **ready**
(all pieces verified and every payload generation present), otherwise
`409` with the unverified piece list. With `pl` omitted the piece length
defaults to 16384; an explicit `pl` must be a power of two ≥ 16384 (`400`
otherwise). The service streams the acknowledged v1 files in 16 KiB blocks,
computes the BEP-52 trees and piece layers, emits a canonical pure-v2
`.torrent` (SHA-256 info hash, 64 hex chars), and registers it as a new
torrent. The v2 payload files are **hardlinks to the v1 generation inodes**
on the same volume: upgrading never duplicates bulk data, and block repairs
that pass a root proof write only canonical bytes. Repeating the same
`(v1, pl)` is idempotent (persisted `source` mapping; survives restart);
re-importing the exported v2 bytes is a no-op. If an identical-info v2 was
already registered, the upgrade converges to it and adopts shared state.

Because payload inodes are shared and `/volume` deduplicates `(st_dev,
st_ino)`, the occupied volume for an upgraded pair is at most one copy of
the package plus metadata — well within
`1.2 × single-copy length + 4 MiB` (checked by the v2 e2e). Generation
swaps on full-file uploads and per-block pwrite commits keep slow readers
on the inode they opened; each torrent has its own lock, so other torrents
sharing the volume are unaffected.

## Consistency, concurrency, and resource bounds

* **Only acknowledged changes survive restarts.** Uploads stream to
  `tmp/`, then commit under a per-torrent lock: rename to
  `data/<file>.<generation>`, fsync, atomic `state.json` replace
  (tmp+fsync+rename), and only then the success response. Block repairs
  pwrite exactly the block, fsync the fd, set the confirmation bitmap and
  atomically commit `state.json`. Startup wipes `tmp/` and deletes
  generations/bitmaps the committed state does not name; `kill -9` mid-write
  plus restart leaves exactly the acknowledged state (verified by both e2e
  suites).
* **Slow pulls don't block and see start-of-pull bytes.** Exports open the
  current generation fds under a short lock, then stream lock-free; a
  concurrent upload swaps in a new inode (the reader keeps the old one);
  proof-valid block writes are canonical bytes. Locks are per torrent.
* **Bounded memory.** Fixed 256 KiB streaming buffers; block bodies are at
  most one 16 KiB block; forged Content-Lengths are rejected before the
  body is read; metainfo is capped at 32 MiB; hashes are kept as flat
  bytes / compact bitmaps; `/status` is streamed chunked JSON. Nothing in
  the block path scales with total declared length.
* **Idle volume ≤ 1.2 × total length + 4 MiB** under the aggregate
  formula; payload files are sparse (`ftruncate`), only written blocks
  allocate, old generations are unlinked at commit, hardlinked upgrades
  count once, and `tmp/` is empty at idle. Check with `GET /volume`.

## Samples & tests

* `samples/valid/` — original v1 single/multi torrents plus payloads.
* `samples/bad_torrents/` — one v1 rejection class per file.
* `samples/bad_pieces/` — corrupt / short / over-long v1 pieces and a
  bad-block blob.
* `samples/valid/v2/` — canonical **pure v2** samples:
  `single-v2.torrent` (50000 B, pl=16 KiB, 4 blocks/layer hashes),
  `multi-v2.torrent` (demo-pack, natural tree, pl=16 KiB),
  `multi-v2-pl32k.torrent` (pl=32 KiB layer depth),
  `multi-v2-wrapped.torrent` (tree rooted under the torrent name).
* `samples/valid/v2/proofs/manifest.json` — every block's offset/length,
  leaf SHA-256, file root and `X-Proof` hex; plus one
  `*__block<b>.X-Proof` file per block for direct replay.
* `samples/bad_v2/` — 21 bad v2 torrents (small/non-power-of-two piece
  length, bad `meta version`, v1-key mixing, empty-key-with-children,
  root-is-file, zero/negative length, missing/wrong-typed/extra
  `piece layers`, wrong layer hash count, root-reduction mismatch,
  `pieces root` mismatch, illegal paths, non-canonical key order,
  truncation, trailing bytes) and `samples/bad_v2/blocks/` with a corrupt
  block, a wrong-sibling proof and a truncated proof.
* `tools/make_samples.py` — regenerates the entire corpus deterministically
  (the v2 Merkle code is cross-checked against the official BEP-52
  reference creator algorithm).
* `tools/e2e_test.py` — the original v1 suite (registration/offsets, bad
  blocks, piece repair, exports/re-import, `kill -9` recovery, slow-pull
  concurrency, volume budget).
* `tools/e2e_v2_test.py` — the v2 suite: good/bad v2 registration with
  offsets, proof GET matrix (all manifest blocks + path variants + proof
  failures), block PUT grid/root/stream checks and repair cycle,
  ready-gated `/v2` synthesis with `pl` handling and idempotency,
  re-import consistency, hardlink/inode sharing and the 1.2×+4 MiB bound,
  shared-volume/slow-reader concurrency, and `kill -9` confirmation
  persistence (111 checks).

```sh
python3 tools/make_samples.py
python3 tools/e2e_test.py
python3 tools/e2e_v2_test.py
```

## Layout

```
app/bencode.py      strict canonical bencode parser (iterative, offsets)
app/torrentmeta.py  BEP-3 + BEP-52 metainfo validation, metadata model
app/bep52.py        16KiB SHA-256 Merkle trees, piece layers, X-Proof, v2 builder
app/storage.py      volume layout, crash-safe commits, block state, hardlink upgrades
app/server.py       HTTP API (ThreadingHTTPServer)
app/main.py         entry point
tools/              sample generator + v1/v2 end-to-end tests
samples/            generated v1 + v2 sample corpus and proof artifacts
```
