"""Persistent, crash-safe storage for registered torrents.

On-disk layout under the data directory:

    <data>/torrents/<info_hash_hex>/
        torrent          raw (canonical) .torrent bytes, written tmp+rename
        state.json       committed state, written tmp+fsync+rename
        data/<i>.<gen>   payload of declared file <i>, generation <gen>
        tmp/             in-progress upload/repair buffers (wiped on boot)

Crash rules (only acknowledged changes survive restarts):
  * a file upload is streamed to tmp/, hashed, then committed under the
    torrent lock by rename to data/<i>.<gen+1>, fsync, state commit, and
    only then is the success response sent; a crash before the state commit
    leaves an orphan generation that startup cleanup deletes;
  * a piece repair is hash-checked first, then pwritten into the current
    generation files and committed to state; a crash mid-write leaves the
    piece marked unverified, which is consistent;
  * state.json is replaced atomically, so restarts always see either the
    old or the new committed state.
"""

import base64
import bisect
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import uuid

from torrentmeta import parse_torrent
import bep52

CHUNK = 1 << 18  # 256 KiB streaming buffer


def log(msg):
    sys.stderr.write("[%s] %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
    sys.stderr.flush()


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path, data):
    """Write *data* to *path* atomically (tmp file + fsync + rename)."""
    tmp = os.path.join(os.path.dirname(path), ".tmp-" + uuid.uuid4().hex)
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)
    _fsync_dir(os.path.dirname(path))


class FileRec:
    __slots__ = ("gen", "uploaded")

    def __init__(self, gen=None, uploaded=False):
        self.gen = gen          # int generation of data/<i>.<gen>, or None
        self.uploaded = uploaded  # a full-length upload was committed


class TorrentStore:
    """State and disk operations for one registered torrent."""

    def __init__(self, tdir, meta, pieces_ok, frecs, block_ok=None,
                 source=None):
        self.dir = tdir
        self.meta = meta
        self.lock = threading.Lock()
        self.pieces_ok = pieces_ok      # bytearray of 0/1, len == num_pieces
        self.frecs = frecs              # list[FileRec], len == len(meta.files)
        self.source = source            # v2 synthesis provenance: {"v1": ih,"pl": p}
        self._roots_cache = {}          # fi -> trusted 32B root computed from data
        pl = meta.piece_length
        self.franges = []               # per-file (first_piece, last_piece)
        if meta.version == 2:
            # Flat per-file piece index ranges (v2 pieces never span files).
            base = 0
            for f in meta.files:
                npi = (f.length + pl - 1) // pl if f.length > 0 else 0
                self.franges.append((base, base + npi - 1) if npi else (0, -1))
                base += npi
            if block_ok is None:
                block_ok = [bytearray(f.block_count) for f in meta.files]
            self.block_ok = block_ok    # list[bytearray], one bit per 16KiB block
        else:
            self.block_ok = None
            for f in meta.files:
                if f.length == 0 or meta.num_pieces == 0:
                    self.franges.append((0, -1))
                else:
                    self.franges.append((f.offset // pl,
                                         (f.offset + f.length - 1) // pl))
        self.file_starts = [f.offset for f in meta.files]

    def is_ready(self):
        """All declared pieces verified and every payload file present."""
        if self.verified_count() != self.meta.num_pieces:
            return False
        return all(r.gen is not None for r in self.frecs)

    # ------------------------------------------------------------------ paths
    def data_dir(self):
        return os.path.join(self.dir, "data")

    def tmp_dir(self):
        return os.path.join(self.dir, "tmp")

    def data_path(self, idx, gen=None):
        g = self.frecs[idx].gen if gen is None else gen
        return os.path.join(self.data_dir(), "%d.%d" % (idx, g))

    def new_tmp(self, prefix):
        return os.path.join(self.tmp_dir(), "%s-%s" % (prefix, uuid.uuid4().hex))

    # ------------------------------------------------------------------ state
    def state_bytes(self):
        files = [{"gen": r.gen, "uploaded": r.uploaded,
                  "path": f.path_str}
                 for r, f in zip(self.frecs, self.meta.files)]
        if self.meta.version == 2:
            st = {
                "version": 2,
                "pieces_ok": base64.b64encode(bytes(self.pieces_ok)).decode("ascii"),
                "blocks": [base64.b64encode(bytes(b)).decode("ascii")
                           for b in self.block_ok],
                "files": files,
            }
            if self.source:
                st["source"] = self.source
        else:
            st = {
                "version": 1,
                "pieces_ok": base64.b64encode(bytes(self.pieces_ok)).decode("ascii"),
                "files": [{"gen": r.gen, "uploaded": r.uploaded}
                          for r in self.frecs],
            }
        return json.dumps(st, separators=(",", ":")).encode("ascii")

    def commit_state_locked(self):
        _atomic_write(os.path.join(self.dir, "state.json"), self.state_bytes())

    # ------------------------------------------------------------- geometry
    def piece_span(self, p):
        """Return [(file_index, file_offset, length)] covering piece *p*."""
        meta = self.meta
        pl = meta.piece_length
        s = p * pl
        e = min(s + pl, meta.total_length)
        out = []
        i = bisect.bisect_right(self.file_starts, s) - 1
        if i < 0:
            i = 0
        files = meta.files
        while i < len(files):
            f = files[i]
            fs = max(s, f.offset)
            fe = min(e, f.offset + f.length)
            if fs < fe:
                out.append((f.index, fs - f.offset, fe - fs))
            if f.offset + f.length >= e:
                break
            i += 1
        return out

    def file_verified(self, idx):
        a, b = self.franges[idx]
        if a > b:
            return True  # zero-length file: vacuously verified
        ok = self.pieces_ok
        for p in range(a, b + 1):
            if not ok[p]:
                return False
        return True

    def verified_count(self):
        return sum(1 for v in self.pieces_ok if v)

    # --------------------------------------------------------------- hashing
    def _hash_span_locked(self, p):
        """Hash piece *p* from current generation files. None if unreadable."""
        h = hashlib.sha1()
        for fi, foff, ln in self.piece_span(p):
            rec = self.frecs[fi]
            if rec.gen is None:
                return None
            try:
                fd = os.open(self.data_path(fi), os.O_RDONLY)
            except OSError:
                return None
            try:
                off = foff
                rem = ln
                while rem > 0:
                    d = os.pread(fd, min(CHUNK, rem), off)
                    if not d:
                        return None
                    h.update(d)
                    off += len(d)
                    rem -= len(d)
            finally:
                os.close(fd)
        return h.digest()

    # --------------------------------------------------------------- upload
    def commit_upload(self, idx, tmp_path):
        """Replace declared file *idx* with the fully received *tmp_path*.

        Recomputes every overlapping piece. Returns a result dict.
        Caller must have streamed exactly the declared length into tmp_path.
        """
        if self.meta.version == 2:
            return self.commit_upload_v2(idx, tmp_path)
        meta = self.meta
        f = meta.files[idx]
        pl = meta.piece_length
        a, b = self.franges[idx]

        # Pieces fully inside the file's global range are hashed from the
        # tmp file (its bytes are exclusively ours) before taking the lock.
        inside_ok = {}
        if a <= b:
            fo, fl = f.offset, f.length
            p0 = (fo + pl - 1) // pl
            p1 = (fo + fl) // pl - 1
            if p0 <= p1:
                with open(tmp_path, "rb") as tf:
                    tf.seek(p0 * pl - fo)
                    for p in range(p0, p1 + 1):
                        h = hashlib.sha1()
                        rem = pl
                        while rem > 0:
                            d = tf.read(min(CHUNK, rem))
                            if not d:
                                break
                            h.update(d)
                            rem -= len(d)
                        inside_ok[p] = (rem == 0 and
                                        h.digest() == meta.piece_hash(p))

        with self.lock:
            old_gen = self.frecs[idx].gen
            new_gen = (old_gen or 0) + 1
            final = self.data_path(idx, new_gen)
            os.rename(tmp_path, final)
            _fsync_dir(self.data_dir())
            self.frecs[idx].gen = new_gen
            self.frecs[idx].uploaded = True
            # Boundary pieces (at most two) may span neighbour files; hash
            # them from the now-current on-disk state for consistency with
            # any repairs committed while we were streaming.
            for p in (a, b):
                if a <= p <= b and p not in inside_ok:
                    dig = self._hash_span_locked(p)
                    inside_ok[p] = (dig is not None and
                                    dig == meta.piece_hash(p))
            for p, ok in inside_ok.items():
                self.pieces_ok[p] = 1 if ok else 0
            self.commit_state_locked()
            if old_gen is not None:
                try:
                    os.unlink(self.data_path(idx, old_gen))
                except OSError:
                    pass
            file_ok = self.file_verified(idx)

        return {
            "path": f.path_str,
            "length": f.length,
            "uploaded": True,
            "file_verified": file_ok,
            "pieces": [
                {"index": p, "verified": bool(inside_ok.get(p, False)),
                 "sha1": meta.piece_hash(p).hex()}
                for p in range(a, b + 1)
            ] if a <= b else [],
        }

    # ------------------------------------------------------- v2 file upload
    def commit_upload_v2(self, idx, tmp_path):
        """Commit a full-length v2 file upload and verify its Merkle layers.

        The tmp file is renamed to a new generation under the lock (slow
        readers keep the old inode). The file is then hashed in 16 KiB
        blocks: the root must match the metainfo root and each per-piece
        layer node must match the stored piece layer.
        """
        meta = self.meta
        f = meta.files[idx]
        pl = meta.piece_length
        a, b = self.franges[idx]
        q = bep52.blocks_per_piece(pl)

        with open(tmp_path, "rb") as tf:
            root_calc, piece_roots, layer_calc = bep52.compute_file_merkle(
                tf.fileno(), f.length, pl)
        root_trusted = f.root
        root_ok = root_trusted is None or root_calc == root_trusted
        if root_trusted is None:
            f.root = root_calc
            self._roots_cache[idx] = root_calc
        else:
            self._roots_cache[idx] = root_trusted

        # Per-piece verification against the metainfo layer hashes.
        piece_flags = []
        for j, pr in enumerate(piece_roots):
            want = meta.piece_hash(a + j)
            piece_flags.append(pr == want)

        with self.lock:
            old_gen = self.frecs[idx].gen
            new_gen = (old_gen or 0) + 1
            final = self.data_path(idx, new_gen)
            os.rename(tmp_path, final)
            _fsync_dir(self.data_dir())
            self.frecs[idx].gen = new_gen
            self.frecs[idx].uploaded = True
            # Block confirmation bits: every block of a matching piece is
            # cryptographically bound to the canonical layer node; an
            # unmatched piece leaves its blocks unconfirmed.
            bm = self.block_ok[idx]
            nb = f.block_count
            for j, ok in enumerate(piece_flags):
                p0 = j * q
                p1 = min((j + 1) * q, nb)
                for t in range(p0, p1):
                    bm[t] = 1 if ok else 0
                if a + j < len(self.pieces_ok):
                    self.pieces_ok[a + j] = 1 if ok else 0
            self.commit_state_locked()
            if old_gen is not None:
                try:
                    os.unlink(self.data_path(idx, old_gen))
                except OSError:
                    pass
            file_ok = self.file_verified(idx)

        return {
            "path": f.path_str,
            "version": 2,
            "length": f.length,
            "uploaded": True,
            "file_verified": file_ok,
            "root": root_calc.hex(),
            "root_match": root_ok,
            "blocks": f.block_count,
            "blocks_verified": sum(self.block_ok[idx]),
            "pieces": [
                {"index": a + j, "local_index": j,
                 "sha256": piece_roots[j].hex(),
                 "verified": bool(piece_flags[j])}
                for j in range(len(piece_roots))
            ],
        }

    # ------------------------------------------------------------- v2 blocks
    def trusted_root(self, fi):
        f = self.meta.files[fi]
        if f.root is not None:
            return f.root
        return self._roots_cache.get(fi)

    def read_block_locked(self, fi, b):
        """Read one 16 KiB block from the current generation (caller holds
        the lock only for the quick open+pread). Returns None if no data."""
        f = self.meta.files[fi]
        ln = bep52.block_length(f.length, b)
        rec = self.frecs[fi]
        if rec.gen is None:
            return None
        fd = os.open(self.data_path(fi), os.O_RDONLY)
        try:
            return bep52.pread_exact(fd, bep52.block_offset(b), ln)
        finally:
            os.close(fd)

    def commit_block(self, fi, b, tmp_path):
        """Proof-verified block repair: splice exactly block *b* into the
        file's current generation and persist the confirmation bitmap.

        The proof/root check is performed by the caller before this method.
        Returns True if the on-disk bytes actually changed. Only the block
        range is written; no other file, torrent, or generation is touched.
        """
        meta = self.meta
        f = meta.files[fi]
        pl = meta.piece_length
        q = bep52.blocks_per_piece(pl)
        off = bep52.block_offset(b)
        ln = bep52.block_length(f.length, b)
        with self.lock:
            with open(tmp_path, "rb") as tf:
                data = tf.read(ln)
            if len(data) != ln:
                raise IOError("block buffer length mismatch")
            rec = self.frecs[fi]
            created = False
            if rec.gen is None:
                rec.gen = 1
                rec.uploaded = False
                path = self.data_path(fi)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o644)
                os.ftruncate(fd, f.length)  # sparse
                created = True
            else:
                path = self.data_path(fi)
                fd = os.open(path, os.O_WRONLY)
            changed = True
            try:
                try:
                    ro = os.open(path, os.O_RDONLY)
                    try:
                        cur = bep52.pread_exact(ro, off, ln)
                    except IOError:
                        cur = None
                    finally:
                        os.close(ro)
                    if cur == data:
                        changed = False
                except OSError:
                    cur = None
                os.pwrite(fd, data, off)
                os.fsync(fd)
            finally:
                os.close(fd)
            if created:
                _fsync_dir(self.data_dir())
            self.block_ok[fi][b] = 1
            # Mark the containing flat piece verified once all its blocks
            # are confirmed (the proof already binds each block to root).
            j = b // q
            a = self.franges[fi][0]
            nb = f.block_count
            p0 = j * q
            p1 = min((j + 1) * q, nb)
            if all(self.block_ok[fi][t] for t in range(p0, p1)):
                if 0 <= a + j < len(self.pieces_ok):
                    self.pieces_ok[a + j] = 1
            self.commit_state_locked()
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return changed

    # --------------------------------------------------------------- repair
    def commit_repair(self, p, tmp_path):
        """Splice the hash-verified piece *p* (in tmp_path) into its files.

        Only the file slices spanned by the piece are modified. Caller must
        have verified the piece length and SHA-1 already.
        """
        meta = self.meta
        with self.lock:
            if self.pieces_ok[p]:
                # already verified: correct bytes are immutable, nothing to do
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return False
            created = False
            with open(tmp_path, "rb") as tf:
                poff = 0
                for fi, foff, ln in self.piece_span(p):
                    rec = self.frecs[fi]
                    if rec.gen is None:
                        rec.gen = 1
                        path = self.data_path(fi)
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                     0o644)
                        os.ftruncate(fd, meta.files[fi].length)  # sparse
                        created = True
                    else:
                        path = self.data_path(fi)
                        fd = os.open(path, os.O_WRONLY)
                    try:
                        rem = ln
                        toff = poff
                        woff = foff
                        while rem > 0:
                            d = os.pread(tf.fileno(), min(CHUNK, rem), toff)
                            if not d:
                                raise IOError("short read on repair buffer")
                            os.pwrite(fd, d, woff)
                            toff += len(d)
                            woff += len(d)
                            rem -= len(d)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    poff += ln
            if created:
                _fsync_dir(self.data_dir())
            self.pieces_ok[p] = 1
            self.commit_state_locked()
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return True

    # --------------------------------------------------------------- export
    def open_piece_locked(self, p):
        """Open fds for the current generation of piece *p*.

        Returns [(fd, file_offset, length)]. Caller closes the fds and may
        stream without holding the lock: a rename swaps in a new inode while
        these fds keep the acknowledged bytes alive.
        """
        out = []
        try:
            for fi, foff, ln in self.piece_span(p):
                rec = self.frecs[fi]
                if rec.gen is None:
                    raise IOError("file %d has no data" % fi)
                fd = os.open(self.data_path(fi), os.O_RDONLY)
                out.append((fd, foff, ln))
        except (IOError, OSError):
            for fd, _, _ in out:
                os.close(fd)
            raise
        return out

    def open_file_locked(self, idx):
        """Open the current generation of file *idx*; None if zero-length."""
        rec = self.frecs[idx]
        if rec.gen is None:
            if self.meta.files[idx].length == 0:
                return None
            raise IOError("file %d has no data" % idx)
        return os.open(self.data_path(idx), os.O_RDONLY)


class Store:
    """The whole volume: every registered torrent."""

    def __init__(self, data_dir):
        self.dir = data_dir
        self.tdir = os.path.join(data_dir, "torrents")
        os.makedirs(self.tdir, exist_ok=True)
        self.lock = threading.Lock()
        self.torrents = {}  # info_hash_hex -> TorrentStore
        # (source v1 info_hash, v2 piece length) -> synthesized v2 ih
        self.v2_source_map = {}
        self._load_all()

    # -------------------------------------------------------------- startup
    def _load_all(self):
        for name in sorted(os.listdir(self.tdir)):
            path = os.path.join(self.tdir, name)
            if name.startswith(".tmp-") or name.endswith(".tmp"):
                shutil.rmtree(path, ignore_errors=True)
                continue
            if not os.path.isdir(path):
                continue
            try:
                self._load_one(name, path)
            except Exception as e:  # keep the daemon resident on corruption
                log("WARNING: not loading %s: %s" % (name, e))

    def _load_one(self, name, path):
        tfile = os.path.join(path, "torrent")
        sfile = os.path.join(path, "state.json")
        if not (os.path.isfile(tfile) and os.path.isfile(sfile)):
            # registration was never acknowledged -> drop it
            shutil.rmtree(path, ignore_errors=True)
            return
        with open(tfile, "rb") as f:
            raw = f.read()
        meta = parse_torrent(raw)
        if meta.info_hash_hex != name:
            raise ValueError("directory name does not match info_hash")
        with open(sfile, "rb") as f:
            st = json.loads(f.read().decode("ascii"))
        pieces_ok = bytearray(base64.b64decode(st["pieces_ok"]))
        if len(pieces_ok) != meta.num_pieces:
            raise ValueError("state piece count does not match torrent")
        recs = st["files"]
        if len(recs) != len(meta.files):
            raise ValueError("state file count does not match torrent")

        block_ok = None
        source = st.get("source")
        if meta.version == 2:
            blocks_b64 = st.get("blocks")
            if blocks_b64 is None or len(blocks_b64) != len(meta.files):
                raise ValueError("v2 block state does not match torrent")
            block_ok = []
            for f, b64 in zip(meta.files, blocks_b64):
                bm = bytearray(base64.b64decode(b64))
                if len(bm) != f.block_count:
                    raise ValueError("block bitmap length mismatch for %s"
                                     % f.path_str)
                block_ok.append(bm)
            # Path-aware alignment: state records carry the path; reorder
            # them onto the freshly parsed meta file order if needed.
            aligned = [None] * len(meta.files)
            positional = True
            for i, rec in enumerate(recs):
                p = rec.get("path")
                if p is None:
                    continue
                positional = False
                for j, f in enumerate(meta.files):
                    if f.path_str == p or "/".join(f.tree_path) == p:
                        aligned[j] = rec
                        break
            if not positional:
                if any(r is None for r in aligned):
                    raise ValueError("state file paths do not line up")
                recs = aligned

        frecs = [FileRec(rec.get("gen"), bool(rec.get("uploaded")))
                 for rec in recs]
        store = TorrentStore(path, meta, pieces_ok, frecs,
                            block_ok=block_ok, source=source)

        # wipe half-written upload/repair buffers
        shutil.rmtree(store.tmp_dir(), ignore_errors=True)
        os.makedirs(store.tmp_dir(), exist_ok=True)
        os.makedirs(store.data_dir(), exist_ok=True)

        # keep exactly the generations acknowledged by state.json
        keep = set()
        for i, r in enumerate(frecs):
            if r.gen is not None:
                keep.add("%d.%d" % (i, r.gen))
        for fn in os.listdir(store.data_dir()):
            if fn not in keep:
                os.unlink(os.path.join(store.data_dir(), fn))

        # if acknowledged data vanished from disk, drop the dangling state
        changed = False
        for i, r in enumerate(frecs):
            if r.gen is not None and not os.path.exists(store.data_path(i)):
                r.gen = None
                r.uploaded = False
                a, b = store.franges[i]
                for p in range(a, b + 1):
                    store.pieces_ok[p] = 0
                if store.block_ok is not None:
                    for t in range(len(store.block_ok[i])):
                        store.block_ok[i][t] = 0
                changed = True
        if changed:
            store.commit_state_locked()

        self.torrents[name] = store
        if meta.version == 2 and source and source.get("v1"):
            self.v2_source_map[(source["v1"], int(source.get("pl", 0)))] = name
        log("loaded torrent %s (v%d, %d pieces, %d verified)"
            % (name, meta.version, meta.num_pieces,
               store.verified_count()))

    # ----------------------------------------------------------- operations
    def register(self, raw):
        """Register a .torrent. Returns (meta, created). Idempotent."""
        meta = parse_torrent(raw)  # raises TorrentError before any disk write
        ih = meta.info_hash_hex
        with self.lock:
            existing = self.torrents.get(ih)
            if existing is not None:
                return existing.meta, False
            tdir = os.path.join(self.tdir, ih)
            if os.path.exists(tdir):
                # was skipped as corrupt at startup; replace it
                shutil.rmtree(tdir, ignore_errors=True)
            staging = os.path.join(self.tdir, ".tmp-" + uuid.uuid4().hex)
            os.makedirs(os.path.join(staging, "data"))
            os.makedirs(os.path.join(staging, "tmp"))
            _atomic_write(os.path.join(staging, "torrent"), raw)
            store = TorrentStore(
                staging, meta, bytearray(meta.num_pieces),
                [FileRec() for _ in meta.files])
            _atomic_write(os.path.join(staging, "state.json"),
                          store.state_bytes())
            os.rename(staging, tdir)
            _fsync_dir(self.tdir)
            store.dir = tdir
            self.torrents[ih] = store
            log("registered torrent %s (%s, %d bytes, %d pieces)"
                % (ih, meta.name, meta.total_length, meta.num_pieces))
            return meta, True

    def get(self, info_hash_hex):
        return self.torrents.get(info_hash_hex)

    def list(self):
        out = []
        for ih in sorted(self.torrents):
            st = self.torrents[ih]
            with st.lock:
                out.append({
                    "info_hash": ih,
                    "version": st.meta.version,
                    "name": st.meta.name,
                    "total_length": st.meta.total_length,
                    "num_pieces": st.meta.num_pieces,
                    "verified_pieces": st.verified_count(),
                    "complete": st.verified_count() == st.meta.num_pieces,
                })
        return out

    def volume_stats(self):
        # Count each distinct inode once: v1->v2 upgrades hardlink their
        # payloads into the v2 tree, so the shared copy must not be billed
        # twice against the volume budget.
        allocated = 0
        apparent = 0
        seen_inodes = set()
        for root, dirs, files in os.walk(self.dir):
            for name in dirs:
                try:
                    s = os.lstat(os.path.join(root, name))
                except OSError:
                    continue
                key = (s.st_dev, s.st_ino)
                if key not in seen_inodes:
                    seen_inodes.add(key)
                    allocated += s.st_blocks * 512
            for name in files:
                try:
                    s = os.lstat(os.path.join(root, name))
                except OSError:
                    continue
                apparent += s.st_size
                key = (s.st_dev, s.st_ino)
                if key not in seen_inodes:
                    seen_inodes.add(key)
                    allocated += s.st_blocks * 512
        total = sum(st.meta.total_length for st in self.torrents.values())
        budget = int(total * 1.2) + 4 * 1024 * 1024
        return {
            "allocated_bytes": allocated,
            "apparent_bytes": apparent,
            "total_length": total,
            "budget_bytes": budget,
            "within_budget": allocated <= budget,
            "torrents": len(self.torrents),
            "distinct_inodes": len(seen_inodes),
        }

    # ------------------------------------------------------- v1 -> v2 upgrade
    def synthesize_v2(self, v1_st, pl):
        """Build a ready pure-BEP-52 v2 torrent from a ready v1 store.

        The v2 metainfo is computed from the v1's acknowledged payloads;
        the v2 payload files are hardlinks to the v1 generation inodes
        (same volume -> one physical copy), so upgrades never duplicate
        bulk data. Returns (meta, created). Idempotent per (v1 ih, pl).
        """
        v1_ih = v1_st.meta.info_hash_hex
        key = (v1_ih, pl)
        with self.lock:
            existing_ih = self.v2_source_map.get(key)
            if existing_ih is not None and existing_ih in self.torrents:
                return self.torrents[existing_ih].meta, False

            meta, raw, link_map = self._build_v2_from_v1(v1_st, pl)
            ih = meta.info_hash_hex

            # A v2 with identical bytes may already have been registered
            # directly via POST /torrents: adopt it and link its payloads.
            existing = self.torrents.get(ih)
            if existing is not None:
                self._adopt_synthesis(existing, v1_st, pl, link_map)
                self.v2_source_map[key] = ih
                return existing.meta, False

            tdir = os.path.join(self.tdir, ih)
            if os.path.exists(tdir):
                shutil.rmtree(tdir, ignore_errors=True)
            staging = os.path.join(self.tdir, ".tmp-" + uuid.uuid4().hex)
            os.makedirs(os.path.join(staging, "data"))
            os.makedirs(os.path.join(staging, "tmp"))
            _atomic_write(os.path.join(staging, "torrent"), raw)

            nfiles = len(meta.files)
            pieces_ok = bytearray(b"\x01" * meta.num_pieces)
            block_ok = [bytearray(b"\x01" * f.block_count)
                        for f in meta.files]
            frecs = [FileRec(1, True) for _ in range(nfiles)]
            source = {"v1": v1_ih, "pl": pl}
            store = TorrentStore(staging, meta, pieces_ok, frecs,
                                 block_ok=block_ok, source=source)
            _atomic_write(os.path.join(staging, "state.json"),
                          store.state_bytes())

            # Share the acknowledged v1 payload inodes via hardlinks.
            for v2i, v1i in link_map.items():
                src = v1_st.data_path(v1i)
                dst = os.path.join(staging, "data", "%d.1" % v2i)
                os.link(src, dst)
            _fsync_dir(os.path.join(staging, "data"))

            os.rename(staging, tdir)
            _fsync_dir(self.tdir)
            store.dir = tdir
            self.torrents[ih] = store
            self.v2_source_map[key] = ih
            log("synthesized v2 torrent %s from v1 %s (pl=%d, %d files, "
                "hardlinked payloads)" % (ih, v1_ih, pl, nfiles))
            return meta, True

    def _build_v2_from_v1(self, v1_st, pl):
        """Compute v2 meta + canonical bytes from the v1 payloads.

        The v2 file tree uses each v1 file's full API path tuple as its
        tree path (so upgraded paths are identical to the v1 ones); the
        meta file order is the canonical tree walk order, matching what
        a re-parse of the emitted torrent produces.
        """
        from torrentmeta import FileMeta, TorrentMeta

        entries = []  # (tree_path_tuple, length, root, layer, v1_index)
        for v1i, v1f in enumerate(v1_st.meta.files):
            # Resolve/open the current generation under the v1 lock so a
            # concurrent upload swap cannot remove the inode we hash; the
            # open fd pins it even if the generation is unlinked mid-read.
            with v1_st.lock:
                rec = v1_st.frecs[v1i]
                if rec.gen is None:
                    raise RuntimeError("v1 file %d has no acknowledged data"
                                       % v1i)
                src_path = v1_st.data_path(v1i)
                fd = os.open(src_path, os.O_RDONLY)
            try:
                root, _piece_roots, layer = bep52.compute_file_merkle(
                    fd, v1f.length, pl)
            finally:
                os.close(fd)
            entries.append({
                "path": tuple(v1f.path),       # incl. torrent root name
                "length": v1f.length,
                "root": root,
                "layer": layer,
                "v1_index": v1i,
            })

        raw = bep52.build_v2_torrent(v1_st.meta.name, pl, entries,
                                      announce=None)
        # Re-parse our own canonical bytes to obtain the exact meta (order,
        # offsets, validated layers) that a client re-import would see.
        meta = parse_torrent(raw)
        # Map each parsed v2 file back to its source v1 file by path.
        path_to_v1 = {tuple(e["path"]): e["v1_index"] for e in entries}
        link_map = {}
        for v2i, f in enumerate(meta.files):
            tp = tuple(f.tree_path)
            # Synthesis tree paths equal the v1 full path tuples.
            v1i = path_to_v1.get(tp)
            if v1i is None:
                # tolerant fallback: match on the last components
                for e in entries:
                    if tuple(e["path"]) == tp or \
                            tuple(e["path"][-len(tp):]) == tp:
                        v1i = e["v1_index"]
                        break
            if v1i is None:
                raise RuntimeError("could not map v2 file %s to v1 source"
                                   % f.path_str)
            f.link_src = v1i
            link_map[v2i] = v1i
        return meta, raw, link_map

    def _adopt_synthesis(self, existing, v1_st, pl, link_map):
        """Attach shared payloads/state to a v2 already registered directly."""
        with existing.lock:
            if existing.source is None:
                existing.source = {"v1": v1_st.meta.info_hash_hex, "pl": pl}
            for v2i, v1i in link_map.items():
                rec = existing.frecs[v2i]
                if rec.gen is None:
                    rec.gen = 1
                    rec.uploaded = True
                    dst = existing.data_path(v2i)
                    os.link(v1_st.data_path(v1i), dst)
                if existing.block_ok is not None:
                    existing.block_ok[v2i] = bytearray(
                        b"\x01" * existing.meta.files[v2i].block_count)
                a, b = existing.franges[v2i]
                for p in range(a, b + 1):
                    if 0 <= p < len(existing.pieces_ok):
                        existing.pieces_ok[p] = 1
            _fsync_dir(existing.data_dir())
            existing.commit_state_locked()
