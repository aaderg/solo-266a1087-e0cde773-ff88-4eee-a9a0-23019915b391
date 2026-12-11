"""BEP-52 (BitTorrent v2) helpers: 16 KiB block Merkle trees, canonical
``file tree`` / ``piece layers`` construction and X-Proof paths.

The construction follows BEP-52 and the official reference creator
(``bep_0052_torrent_creator.py``):

* every file is split into fixed 16 KiB blocks; the last block may be short
  and is hashed as-is (no byte padding);
* leaf hashes are SHA-256 of the block bytes;
* missing leaf hashes needed to balance the tree are replaced by 32 zero
  bytes (``ZERO_HASH``); internal nodes are ``SHA-256(left || right)`` with
  a perfect pairwise reduction;
* a piece-layer hash is the node ``log2(piece_length / 16384)`` levels
  above the leaves; the layer value is the concatenation of exactly the
  nodes covering real data (one per logical piece of the file);
* the ``piece layers`` dictionary is a *top-level* metainfo key mapping the
  file Merkle root (32 bytes) to that layer value, and contains one entry
  per file strictly larger than ``piece length`` ("multi-piece files").

Standard library only.
"""

import hashlib
import os

BLOCK_SIZE = 1 << 14          # 16 KiB: the fixed v2 Merkle leaf/block size
MIN_PIECE_LENGTH = BLOCK_SIZE  # BEP-52: piece length >= 16 KiB
HASH_SIZE = 32                 # SHA-256 digest length
ZERO_HASH = b"\x00" * HASH_SIZE


class ProofError(ValueError):
    """A malformed or non-matching Merkle proof."""


# ----------------------------------------------------------------- geometry
def pow2_ceil(n):
    """Smallest power of two >= n (n >= 1)."""
    return 1 << (n - 1).bit_length()


def is_power_of_two(n):
    return isinstance(n, int) and n > 0 and (n & (n - 1)) == 0


def block_count(length):
    """Number of 16 KiB blocks of a file of *length* bytes."""
    if length <= 0:
        return 0
    return (length + BLOCK_SIZE - 1) // BLOCK_SIZE


def block_offset(b):
    return b * BLOCK_SIZE


def block_length(length, b):
    """Byte length of block *b* (0-based) of a file of *length*."""
    off = b * BLOCK_SIZE
    if off >= length:
        raise IndexError("block %d is beyond file length %d" % (b, length))
    return min(BLOCK_SIZE, length - off)


def proof_depth(nblocks):
    """Number of sibling hashes in a leaf-to-root proof for a block.

    The file tree is balanced with zero leaf hashes up to the next power of
    two, so the depth is ``log2(next_pow2(nblocks))``.
    """
    if nblocks <= 1:
        return 0
    return pow2_ceil(nblocks).bit_length() - 1


def blocks_per_piece(piece_length):
    return piece_length // BLOCK_SIZE


# ------------------------------------------------------------------- hashing
def sha256_digest(data):
    return hashlib.sha256(data).digest()


def reduce_nodes(hashes):
    """Pairwise SHA-256 reduction of a power-of-two list of node hashes."""
    level = list(hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = nxt
    if not level:
        return ZERO_HASH
    return level[0]


def root_from_leaves(leaf_hashes):
    """Canonical file root from block leaf hashes.

    Pads the leaf array with zero hashes to the next power of two and runs
    the perfect pairwise reduction ("leaf zero-padding, hash reduction to
    the root").
    """
    n = len(leaf_hashes)
    if n == 0:
        return ZERO_HASH
    p = pow2_ceil(n)
    if p != n:
        leaf_hashes = list(leaf_hashes) + [ZERO_HASH] * (p - n)
    return reduce_nodes(leaf_hashes)


def pread_exact(fd, offset, length):
    """Read exactly *length* bytes at *offset* via pread (bounded loop)."""
    out = bytearray()
    while len(out) < length:
        chunk = os.pread(fd, length - len(out), offset + len(out))
        if not chunk:
            break
        out += chunk
    if len(out) != length:
        raise IOError("short read: wanted %d bytes at %d, got %d"
                      % (length, offset, len(out)))
    return bytes(out)


def _assemble_merkle(leaves, length, piece_length):
    """Group block leaf hashes into piece layers and the file root."""
    q = blocks_per_piece(piece_length)
    m = (length + piece_length - 1) // piece_length if length > 0 else 0
    piece_roots = []
    for j in range(m):
        group = leaves[j * q:(j + 1) * q]
        if len(group) == q:
            piece_roots.append(reduce_nodes(group))
        elif m == 1:
            # The only piece: balance its (possibly short) block list to the
            # next power of two rather than to the piece boundary.
            piece_roots.append(root_from_leaves(group))
        else:
            # Last short piece of a multi-piece file: pad to a full piece of
            # zero leaf hashes.
            padded = group + [ZERO_HASH] * (q - len(group))
            piece_roots.append(reduce_nodes(padded))

    if m <= 1:
        root = piece_roots[0] if piece_roots else ZERO_HASH
    else:
        # Balance the piece layer itself with nodes that cover only zero
        # leaves (the root of a full piece made of zero hashes).
        zero_piece = reduce_nodes([ZERO_HASH] * q)
        mp = pow2_ceil(m)
        nodes = piece_roots + [zero_piece] * (mp - m)
        root = reduce_nodes(nodes)

    layer = b"".join(piece_roots) if length > piece_length else b""
    return root, piece_roots, layer


def compute_file_merkle(fd, length, piece_length):
    """Stream a file from *fd* and compute its BEP-52 Merkle artifacts.

    Returns ``(root, piece_roots, layer)`` where

    * ``root`` is the 32-byte file Merkle root (also the ``piece layers``
      dictionary key for multi-piece files and the ``pieces root`` value);
    * ``piece_roots`` is the list of 32-byte layer nodes, one per logical
      piece of ``piece_length`` bytes (the correct layer for the torrent);
    * ``layer`` is their concatenation, or ``b""`` when the file is not
      larger than ``piece_length`` (BEP-52 omits its piece-layers entry).

    Only fixed-size block buffers are used while reading; the retained hash
    list is O(number of 16 KiB blocks), which is the metainfo-scale state.
    """
    nb = block_count(length)
    leaves = []
    for b in range(nb):
        ln = block_length(length, b)
        block = pread_exact(fd, block_offset(b), ln)
        leaves.append(sha256_digest(block))
    return _assemble_merkle(leaves, length, piece_length)


def compute_file_merkle_bytes(data, piece_length):
    """In-memory variant of :func:`compute_file_merkle` (sample tooling)."""
    length = len(data)
    nb = block_count(length)
    leaves = []
    for b in range(nb):
        ln = block_length(length, b)
        start = block_offset(b)
        leaves.append(sha256_digest(data[start:start + ln]))
    return _assemble_merkle(leaves, length, piece_length)


def root_from_piece_layer(layer, piece_length):
    """Recompute a file root from its stored piece-layer value.

    This is the metainfo-only consistency check used at registration (no
    payload available): reduce the layer hashes with the same zero-padding
    rule the creator uses at the piece level.
    """
    if not layer or len(layer) % HASH_SIZE != 0:
        raise ProofError("piece layer must be a concatenation of 32-byte "
                         "hashes")
    hashes = [layer[i:i + HASH_SIZE]
              for i in range(0, len(layer), HASH_SIZE)]
    q = blocks_per_piece(piece_length)
    zero_piece = reduce_nodes([ZERO_HASH] * q)
    m = len(hashes)
    mp = pow2_ceil(m)
    nodes = hashes + [zero_piece] * (mp - m)
    return reduce_nodes(nodes)


# ------------------------------------------------------------------- proofs
def build_proof(leaf_hashes, block_index):
    """Build the leaf-to-root sibling-hash concatenation for *block_index*.

    *leaf_hashes* are the real block leaf hashes (padding is added here).
    Returns raw bytes (``depth * 32``); hex-encode for the ``X-Proof``
    header.
    """
    nb = len(leaf_hashes)
    if not (0 <= block_index < nb):
        raise IndexError("block index %d out of range [0,%d)"
                         % (block_index, nb))
    p = pow2_ceil(nb)
    levels = [list(leaf_hashes) + [ZERO_HASH] * (p - nb)]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([
            hashlib.sha256(prev[i] + prev[i + 1]).digest()
            for i in range(0, len(prev), 2)])
    siblings = []
    idx = block_index
    for level in range(len(levels) - 1):
        siblings.append(levels[level][idx ^ 1])
        idx >>= 1
    return b"".join(siblings)


def parse_proof_header(value):
    """Parse an ``X-Proof`` header into raw sibling bytes.

    Accepts the canonical contiguous hex string (``64*depth`` chars),
    optional ``0x`` prefixes, whitespace/commas/semicolons separators,
    and a JSON-ish array of hex hashes.
    """
    if value is None:
        raise ProofError("missing X-Proof header")
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    text = value.strip()
    if not text:
        return b""
    # JSON array / comma / whitespace separated form: pull 64-hex tokens.
    compact = "".join(ch for ch in text if ch in "0123456789abcdefABCDEF")
    try:
        raw = bytes.fromhex(compact)
    except ValueError as e:
        raise ProofError("X-Proof is not valid hex: %s" % e)
    if text.lstrip().startswith(("[", '"')) or any(
            sep in text for sep in (",", ";", " ", "\t", "\n", "\r")):
        # Separated form: the compacted run must be a whole number of hashes.
        if len(raw) % HASH_SIZE != 0:
            raise ProofError("X-Proof sibling hashes must be 32 bytes each")
        return raw
    if len(raw) % HASH_SIZE != 0:
        raise ProofError("X-Proof length %d is not a multiple of 32"
                         % len(raw))
    return raw


def verify_block_proof(root, block_index, block_bytes, proof, nblocks):
    """Verify *block_bytes* against *root* using the sibling *proof*.

    *proof* is raw concatenated leaf-to-root sibling hashes. The block
    index supplies the left/right direction at every level. Returns True
    only when the reduced root equals *root* and the proof has the exact
    expected depth.
    """
    if not isinstance(proof, (bytes, bytearray)):
        try:
            proof = parse_proof_header(proof)
        except ProofError:
            return False
    depth = proof_depth(nblocks)
    if len(proof) != depth * HASH_SIZE:
        return False
    node = sha256_digest(block_bytes)
    idx = block_index
    for level in range(depth):
        sib = bytes(proof[level * HASH_SIZE:(level + 1) * HASH_SIZE])
        if idx & 1:
            node = sha256_digest(sib + node)
        else:
            node = sha256_digest(node + sib)
        idx >>= 1
    return node == root


# ------------------------------------------------------------- torrent build
def _key_bytes(key):
    if isinstance(key, str):
        return key.encode("utf-8")
    return bytes(key)


def build_file_tree(files):
    """Build the BEP-52 ``file tree`` nested dictionary.

    *files* is an iterable of ``(tree_path_tuple, length, root_bytes)``;
    ``tree_path_tuple`` is the sequence of non-empty path components from
    the tree root to the file's own name key (e.g. ``("docs",
    "readme.txt")`` or ``("single.bin",)``). The leaf is
    ``{b"": {b"length": L, b"pieces root": R}}``.
    """
    tree = {}
    for comps, length, root_hash in files:
        if not comps:
            raise ValueError("a v2 file needs at least one path component")
        node = tree
        for comp in comps[:-1]:
            k = _key_bytes(comp)
            nxt = node.get(k)
            if nxt is None:
                nxt = {}
                node[k] = nxt
            node = nxt
        leaf = {b"length": int(length)}
        if root_hash is not None:
            leaf[b"pieces root"] = bytes(root_hash)
        node[_key_bytes(comps[-1])] = {b"": leaf}
    return tree


def build_v2_torrent(name, piece_length, files, announce=None,
                     meta_version=2):
    """Return canonical bencoded pure-v2 (BEP-52) torrent bytes.

    *files*: iterable of dicts/tuples with keys ``path`` (tree components),
    ``length``, ``root`` (32B) and ``layer`` (raw piece-layer value or
    ``b""`` for single-piece files). The top-level ``piece layers`` dict
    gets one ``root -> layer`` entry per non-empty layer.
    """
    from bencode import bencode

    tree_files = []
    layers = {}
    for f in files:
        comps = tuple(f["path"])
        length = int(f["length"])
        root = bytes(f["root"])
        layer = f.get("layer") or b""
        tree_files.append((comps, length, root))
        if layer:
            if len(root) != HASH_SIZE:
                raise ValueError("piece layers key must be 32 bytes")
            layers[root] = bytes(layer)

    info = {
        b"name": _key_bytes(name),
        b"piece length": int(piece_length),
        b"file tree": build_file_tree(tree_files),
        b"meta version": int(meta_version),
    }
    top = {b"info": info, b"piece layers": layers}
    if announce:
        top[b"announce"] = _key_bytes(announce)
    return bencode(top)
