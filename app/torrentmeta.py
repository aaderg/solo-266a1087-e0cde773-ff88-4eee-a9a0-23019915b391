"""BEP-3 torrent (metainfo) validation on top of the strict bencode parser.

Produces a TorrentMeta describing a single- or multi-file torrent, or raises
TorrentError with a human-readable reason and a byte offset into the
.torrent payload.
"""

import hashlib

from bencode import bparse, BDict, BList, BencodeError
import bep52

MAX_PIECE_LENGTH = 1 << 30          # 1 GiB piece length upper bound
MAX_PATH_COMPONENTS = 64            # per file
MAX_PATH_BYTES = 4096               # joined path length sanity bound
MAX_COMPONENT_BYTES = 255


class TorrentError(Exception):
    def __init__(self, reason, offset):
        self.reason = reason
        self.offset = offset
        super().__init__("%s (at byte offset %d)" % (reason, offset))


def _err(reason, offset):
    raise TorrentError(reason, offset)


def _decode(bs):
    return bs.decode("utf-8", "surrogateescape")


def _check_component(comp, what, offset):
    if not isinstance(comp, bytes):
        _err("%s must be a byte string" % what, offset)
    if comp == b"":
        _err("illegal path: empty %s" % what, offset)
    if comp in (b".", b".."):
        _err("illegal path: %s %r is not allowed" % (what, comp.decode()), offset)
    if b"/" in comp:
        _err("illegal path: %s contains '/'" % what, offset)
    if b"\\" in comp:
        _err("illegal path: %s contains '\\'" % what, offset)
    if b"\x00" in comp:
        _err("illegal path: %s contains NUL" % what, offset)
    if len(comp) > MAX_COMPONENT_BYTES:
        _err("illegal path: %s longer than %d bytes"
             % (what, MAX_COMPONENT_BYTES), offset)


class FileMeta:
    __slots__ = ("index", "path", "path_str", "length", "offset",
                 "tree_path", "root", "layer", "root_offset",
                 "block_count", "link_src")

    def __init__(self, index, path, length, offset, tree_path=None,
                 root=None, layer=None, root_offset=None, link_src=None):
        self.index = index
        self.path = path                    # tuple of str, incl. torrent root name
        self.path_str = "/".join(path)
        self.length = length
        self.offset = offset                # global offset inside the piece stream (v1)
        # BEP-52:
        self.tree_path = tree_path or path  # components inside info file tree
        self.root = root                    # 32B SHA-256 file Merkle root or None
        self.layer = layer                  # raw piece-layer value for this file
        self.root_offset = root_offset      # byte offset of pieces-root value
        self.block_count = bep52.block_count(length)
        self.link_src = link_src            # runtime: source v1 FileMeta index


class TorrentMeta:
    __slots__ = ("version", "info_hash", "info_hash_hex", "name",
                 "piece_length", "pieces", "files", "total_length",
                 "num_pieces", "single", "hash_size", "v2_piece_hashes",
                 "piece_geom", "players_location")

    def piece_hash(self, index):
        if self.version == 2:
            off = index * bep52.HASH_SIZE
            return self.v2_piece_hashes[off:off + bep52.HASH_SIZE]
        return self.pieces[index * 20:(index + 1) * 20]

    def piece_size(self, index):
        if self.version == 2:
            return self.piece_geom[index][3]
        last = self.total_length - index * self.piece_length
        return min(self.piece_length, last)

    def summary(self):
        d = {
            "version": self.version,
            "info_hash": self.info_hash_hex,
            "name": self.name,
            "piece_length": self.piece_length,
            "num_pieces": self.num_pieces,
            "total_length": self.total_length,
            "single_file": self.single,
            "files": [
                {"index": f.index, "path": f.path_str,
                 "length": f.length, "offset": f.offset}
                for f in self.files
            ],
        }
        if self.version == 2:
            d["hash_algorithm"] = "sha256"
            d["block_size"] = bep52.BLOCK_SIZE
            d["files"] = [
                {"index": f.index, "path": f.path_str,
                 "tree_path": "/".join(f.tree_path),
                 "length": f.length,
                 "blocks": f.block_count,
                 "root": f.root.hex() if f.root else None}
                for f in self.files
            ]
        return d


def parse_torrent(data):
    """Validate *data* as a .torrent file. Returns TorrentMeta.

    Raises TorrentError(reason, offset) on any violation.
    """
    try:
        root = bparse(data)
    except BencodeError as e:
        raise TorrentError(e.reason, e.offset)

    if not isinstance(root, BDict):
        _err("bad header: a torrent file must be a bencoded dictionary "
             "starting with 'd'", 0)
    info = root.get(b"info")
    if info is None:
        _err("missing required 'info' dictionary", 0)
    if not isinstance(info, BDict):
        _err("'info' must be a dictionary", root.value_offsets[b"info"])

    # BEP-52 pure v2 torrents are identified by 'file tree' in info and must
    # not carry any BEP-3 layout/hash keys.
    if b"file tree" in info:
        return parse_v2_torrent(data, root, info)

    def ioff(key):
        return info.value_offsets.get(key, info.offset)

    # --- name -------------------------------------------------------------
    name_b = info.get(b"name")
    if name_b is None:
        _err("missing required 'name' in info dictionary", info.offset)
    _check_component(name_b, "name", ioff(b"name"))
    name = _decode(name_b)

    # --- piece length -----------------------------------------------------
    pl = info.get(b"piece length")
    if pl is None:
        _err("missing required 'piece length' in info dictionary", info.offset)
    if not isinstance(pl, int):
        _err("'piece length' must be an integer", ioff(b"piece length"))
    if pl <= 0:
        _err("'piece length' must be positive", ioff(b"piece length"))
    if pl > MAX_PIECE_LENGTH:
        _err("'piece length' %d exceeds maximum %d"
             % (pl, MAX_PIECE_LENGTH), ioff(b"piece length"))

    # --- pieces -----------------------------------------------------------
    pieces_b = info.get(b"pieces")
    if pieces_b is None:
        _err("missing required 'pieces' in info dictionary", info.offset)
    if not isinstance(pieces_b, bytes):
        _err("'pieces' must be a byte string", ioff(b"pieces"))
    if len(pieces_b) % 20 != 0:
        _err("'pieces' length %d is not a multiple of 20 (SHA-1 size)"
             % len(pieces_b), ioff(b"pieces"))

    # --- files ------------------------------------------------------------
    has_length = b"length" in info
    has_files = b"files" in info
    if has_length and has_files:
        _err("conflicting info: both 'length' (single-file) and 'files' "
             "(multi-file) present", ioff(b"files"))
    if not has_length and not has_files:
        _err("missing file layout: need either 'length' (single-file) or "
             "'files' (multi-file) in info dictionary", info.offset)

    files = []
    single = has_length
    if single:
        length = info[b"length"]
        if not isinstance(length, int) or length < 0:
            _err("'length' must be a non-negative integer", ioff(b"length"))
        files.append(FileMeta(0, (name,), length, 0, tree_path=()))
    else:
        flist = info[b"files"]
        if not isinstance(flist, BList):
            _err("'files' must be a list", ioff(b"files"))
        if not flist:
            _err("'files' must be a non-empty list", ioff(b"files"))
        off = 0
        for i, fe in enumerate(flist):
            feoff = flist.elem_offsets[i]
            if not isinstance(fe, BDict):
                _err("file entry #%d must be a dictionary" % i, feoff)
            flen = fe.get(b"length")
            if not isinstance(flen, int) or flen < 0:
                _err("file entry #%d: 'length' must be a non-negative integer"
                     % i, fe.value_offsets.get(b"length", feoff))
            fpath = fe.get(b"path")
            if not isinstance(fpath, BList) or not fpath:
                _err("file entry #%d: 'path' must be a non-empty list" % i,
                     fe.value_offsets.get(b"path", feoff))
            if len(fpath) > MAX_PATH_COMPONENTS:
                _err("file entry #%d: path deeper than %d components"
                     % (i, MAX_PATH_COMPONENTS),
                     fe.value_offsets.get(b"path", feoff))
            comps = []
            for j, cb in enumerate(fpath):
                _check_component(cb, "path component of file entry #%d" % i,
                                 fpath.elem_offsets[j])
                comps.append(_decode(cb))
            full = (name,) + tuple(comps)
            plen = sum(len(c.encode("utf-8", "surrogateescape")) + 1
                       for c in full)
            if plen > MAX_PATH_BYTES:
                _err("file entry #%d: joined path longer than %d bytes"
                     % (i, MAX_PATH_BYTES), feoff)
            files.append(FileMeta(i, full, flen, off,
                                  tree_path=tuple(comps)))
            off += flen

    # --- path conflicts ---------------------------------------------------
    file_set = set()
    for f in files:
        if f.path in file_set:
            _err("conflicting paths: duplicate file path '%s'" % f.path_str,
                 ioff(b"files") if not single else ioff(b"length"))
        file_set.add(f.path)
    for f in files:
        for k in range(1, len(f.path)):
            if f.path[:k] in file_set:
                _err("conflicting paths: '%s' is used as both file and "
                     "directory" % "/".join(f.path[:k]),
                     ioff(b"files") if not single else ioff(b"length"))

    # --- pieces vs total length -------------------------------------------
    total = sum(f.length for f in files)
    num_pieces = (total + pl - 1) // pl if total > 0 else 0
    want = 20 * num_pieces
    if len(pieces_b) != want:
        _err("pieces mismatch: total length %d with piece length %d needs "
             "%d piece hash(es) (%d bytes), but 'pieces' has %d bytes "
             "(%d hash(es))" % (total, pl, num_pieces, want,
                                len(pieces_b), len(pieces_b) // 20),
             ioff(b"pieces"))

    meta = TorrentMeta()
    meta.version = 1
    meta.info_hash = hashlib.sha1(data[info.offset:info.end]).digest()
    meta.info_hash_hex = meta.info_hash.hex()
    meta.name = name
    meta.piece_length = pl
    meta.pieces = pieces_b
    meta.files = files
    meta.total_length = total
    meta.num_pieces = num_pieces
    meta.single = single
    meta.hash_size = 20
    meta.v2_piece_hashes = b""
    meta.piece_geom = []
    meta.players_location = None
    return meta


# ====================================================================== BEP-52
def parse_v2_torrent(data, root, info):
    """Validate a pure BEP-52 v2 torrent and build its TorrentMeta.

    All violations raise TorrentError(reason, offset) where offset points at
    the offending bencode token/value.
    """
    def ioff(key):
        return info.value_offsets.get(key, info.offset)

    # --- meta version (spec: check first) ----------------------------------
    mv = info.get(b"meta version")
    if mv is not None:
        if not isinstance(mv, int) or isinstance(mv, bool) or mv != 2:
            _err("unsupported 'meta version' %r: this service supports "
                 "BEP-52 meta version 2" % (mv,), ioff(b"meta version"))

    # --- name --------------------------------------------------------------
    name_b = info.get(b"name")
    if name_b is None:
        _err("missing required 'name' in info dictionary", info.offset)
    _check_component(name_b, "name", ioff(b"name"))
    name = _decode(name_b)

    # --- piece length: >= 16 KiB and a power of two ------------------------
    pl = info.get(b"piece length")
    if pl is None:
        _err("missing required 'piece length' in info dictionary", info.offset)
    if not isinstance(pl, int) or isinstance(pl, bool):
        _err("'piece length' must be an integer", ioff(b"piece length"))
    if pl < bep52.MIN_PIECE_LENGTH:
        _err("v2 'piece length' %d is below the BEP-52 minimum %d (16 KiB)"
             % (pl, bep52.MIN_PIECE_LENGTH), ioff(b"piece length"))
    if not bep52.is_power_of_two(pl):
        _err("v2 'piece length' %d must be a power of two" % pl,
             ioff(b"piece length"))
    if pl > MAX_PIECE_LENGTH:
        _err("'piece length' %d exceeds maximum %d"
             % (pl, MAX_PIECE_LENGTH), ioff(b"piece length"))

    # --- no BEP-3 / hybrid keys inside info --------------------------------
    for v1key in (b"pieces", b"files", b"length"):
        if v1key in info:
            _err("pure v2 torrent must not mix BEP-3 info key %r with "
                 "'file tree' (hybrid torrents are not accepted)"
                 % v1key.decode(), info.key_offsets.get(v1key, info.offset))

    # --- file tree ---------------------------------------------------------
    ft = info.get(b"file tree")
    if ft is None:
        _err("missing required 'file tree' in info dictionary", info.offset)
    if not isinstance(ft, BDict):
        _err("'file tree' must be a dictionary", ioff(b"file tree"))
    if b"" in ft:
        _err("'file tree' root must not itself be a file: the root "
             "dictionary must not contain the zero-length key",
             ft.key_offsets.get(b"", ft.offset))

    files = []

    def walk(node, comps):
        for k, v in node.items():
            koff = node.key_offsets.get(k, node.offset)
            if k == b"":
                # File wrapper: {"": {"length": N[, "pieces root": R]}}.
                if len(node) != 1:
                    _err("illegal file tree node: the zero-length key (file "
                         "marker) must not share its dictionary with other "
                         "child keys (empty key with children)", koff)
                leaf = v
                if not isinstance(leaf, BDict):
                    _err("file leaf for '%s' must be a dictionary"
                         % "/".join(comps), node.value_offsets.get(b"", koff))
                flen = leaf.get(b"length")
                loff = leaf.value_offsets.get(b"length", leaf.offset)
                if not isinstance(flen, int) or isinstance(flen, bool):
                    _err("file '%s': 'length' must be an integer"
                         % "/".join(comps), loff)
                if flen <= 0:
                    _err("v2 file tree requires positive-length files: "
                         "'%s' has length %d (zero-length files are not "
                         "accepted)" % ("/".join(comps), flen), loff)
                root = None
                root_off = None
                pr = leaf.get(b"pieces root")
                if pr is not None:
                    root_off = leaf.value_offsets.get(b"pieces root",
                                                       leaf.offset)
                    if not isinstance(pr, bytes) or len(pr) != bep52.HASH_SIZE:
                        _err("file '%s': optional 'pieces root' must be a "
                             "%d-byte SHA-256 hash string"
                             % ("/".join(comps), bep52.HASH_SIZE), root_off)
                    root = pr
                if len(comps) > MAX_PATH_COMPONENTS:
                    _err("file '%s': path deeper than %d components"
                         % ("/".join(comps), MAX_PATH_COMPONENTS), koff)
                joined = "/".join(comps)
                if len(joined.encode("utf-8", "surrogateescape")) > MAX_PATH_BYTES:
                    _err("file '%s': joined path longer than %d bytes"
                         % (joined, MAX_PATH_BYTES), koff)
                # For v2 the API path is the file-tree path itself; the
                # resolver additionally accepts the info-name-prefixed form
                # used by the v1 interface.
                files.append(FileMeta(
                    len(files), tuple(comps), flen, 0, tree_path=tuple(comps),
                    root=root, root_offset=root_off))
                continue
            _check_component(k, "file tree path component", koff)
            if not isinstance(v, BDict):
                _err("file tree path component '%s' must map to a "
                     "dictionary (directory or file wrapper)"
                     % _decode(k), node.value_offsets.get(k, koff))
            walk(v, comps + (_decode(k),))

    walk(ft, ())
    if not files:
        _err("'file tree' contains no files", ft.offset)

    # --- piece layers (top-level per BEP-52; tolerate info placement) -----
    players = root.get(b"piece layers")
    location = "top-level"
    players_off = root.value_offsets.get(b"piece layers", root.offset)
    if players is None:
        players = info.get(b"piece layers")
        location = "info"
        players_off = ioff(b"piece layers")
    if players is None:
        _err("missing required 'piece layers' dictionary (BEP-52): one "
             "root->layer entry per file larger than piece length",
             root.offset)
    if not isinstance(players, BDict):
        _err("'piece layers' must be a dictionary", players_off)

    entries = []  # (key, value, key_offset, value_offset)
    for k, v in players.items():
        ko = players.key_offsets.get(k, players.offset)
        vo = players.value_offsets.get(k, ko)
        if not isinstance(v, bytes):
            _err("piece layers entry for root %s: layer value must be a "
                 "byte string" % k.hex(), vo)
        if len(k) != bep52.HASH_SIZE:
            _err("piece layers key must be a %d-byte Merkle root (got %d "
                 "bytes)" % (bep52.HASH_SIZE, len(k)), ko)
        if len(v) == 0 or len(v) % bep52.HASH_SIZE != 0:
            _err("piece layer for root %s must be a concatenation of %d-"
                 "byte hashes" % (k.hex(), bep52.HASH_SIZE), vo)
        # The stored key must equal the root obtained by zero-padding the
        # layer hashes and reducing ("叶补零哈希约简合根").
        try:
            calc = bep52.root_from_piece_layer(v, pl)
        except bep52.ProofError as e:
            _err("piece layer for root %s is malformed: %s" % (k.hex(), e),
                 vo)
        if calc != k:
            _err("piece layers root mismatch: key %s is not the root "
                 "reduced from its layer hashes (leaf zero-padding rule); "
                 "reduced root is %s" % (k.hex(), calc.hex()), ko)
        entries.append([k, v, ko, vo, False])

    # --- exact coverage: entries == files strictly larger than pl ----------
    multi = [f for f in files if f.length > pl]
    if len(entries) != len(multi):
        _err("piece layers coverage mismatch: %d layer entr%s but exactly "
             "%d file(s) are larger than piece length %d (entries must "
             "cover multi-piece files only, one each)"
             % (len(entries), "y" if len(entries) == 1 else "ies",
                len(multi), pl), players_off)

    # Match entries to files by layer-hash count and optional pieces root.
    for f in multi:
        m = (f.length + pl - 1) // pl
        match = None
        for e in entries:
            if e[4]:
                continue
            if len(e[1]) // bep52.HASH_SIZE != m:
                continue
            if f.root is not None and e[0] != f.root:
                continue
            match = e
            break
        if match is None:
            if f.root is not None:
                _err("piece layers has no entry keyed by file root %s for "
                     "'%s' (needs %d layer hash(es))"
                     % (f.root.hex(), f.path_str, m),
                     f.root_offset or f.index)
            # Count geometry mismatch: point at a candidate entry's value.
            cand = next((e for e in entries
                         if len(e[1]) // bep52.HASH_SIZE != m), None)
            _err("piece layer for '%s' has wrong number of hashes: file "
                 "length %d with piece length %d needs %d"
                 % (f.path_str, f.length, pl, m),
                 cand[3] if cand else players_off)
        match[4] = True
        f.layer = match[1]
        f.root = match[0]  # trusted root from the validated dictionary key

    for e in entries:
        if not e[4]:
            _err("piece layers entry root %s does not correspond to any "
                 "multi-piece file (piece layers must exactly cover files "
                 "larger than piece length)" % e[0].hex(), e[2])

    # A small (single-piece) file's optional pieces root must not claim a
    # piece-layers key.
    for f in files:
        if f.length <= pl and f.root is not None:
            for e in entries:
                if e[0] == f.root:
                    _err("file '%s' is not larger than piece length %d but "
                         "its 'pieces root' appears as a piece layers key"
                         % (f.path_str, pl), f.root_offset or f.index)

    # --- assemble meta -----------------------------------------------------
    meta = TorrentMeta()
    meta.version = 2
    meta.info_hash = hashlib.sha256(data[info.offset:info.end]).digest()
    meta.info_hash_hex = meta.info_hash.hex()
    meta.name = name
    meta.piece_length = pl
    meta.pieces = b""
    meta.files = files
    meta.total_length = sum(f.length for f in files)
    meta.num_pieces = sum((f.length + pl - 1) // pl for f in files)
    meta.single = len(files) == 1
    meta.hash_size = bep52.HASH_SIZE
    meta.players_location = location

    # Flat per-piece SHA-256 layer hashes in file/walk order, with geometry
    # for status streaming. Each file contributes ceil(L/pl) hashes; for a
    # single-piece file the file root is that piece's layer node.
    flat = bytearray()
    geom = []
    for f in files:
        m = (f.length + pl - 1) // pl
        if f.layer is not None:
            flat += f.layer
            hashes_here = [f.layer[i:i + bep52.HASH_SIZE]
                           for i in range(0, len(f.layer), bep52.HASH_SIZE)]
        else:
            h = f.root or (b"\x00" * bep52.HASH_SIZE)
            flat += h
            hashes_here = [h]
        for j in range(m):
            off = j * pl
            ln = min(pl, f.length - off)
            geom.append((f.index, j, off, ln))
        # sanity: number of layer hashes equals m
        if len(hashes_here) != m:
            _err("internal layer count error for '%s': %d hashes for %d "
                 "pieces" % (f.path_str, len(hashes_here), m),
                 f.root_offset or f.index)
    meta.v2_piece_hashes = bytes(flat)
    meta.piece_geom = geom
    return meta
