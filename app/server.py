"""HTTP API for the persistent seeding / cross-file piece-repair service.

Endpoints (all JSON unless noted):

  POST /torrents                       register a .torrent body
  GET  /torrents                       list registered torrents
  GET  /torrents/<ih>                  alias of .../status
  GET  /torrents/<ih>/status           per-piece and per-file state (streamed)
  GET  /torrents/<ih>/torrent          canonical .torrent, same info_hash
  PUT  /torrents/<ih>/files/<path...>  upload an equal-length file (may
                                       contain bad blocks; overlapping
                                       pieces are recomputed)
  GET  /torrents/<ih>/files/<path...>  stream a fully verified file
  PUT  /torrents/<ih>/pieces/<n>       repair 0-based piece <n> (length and
                                       SHA-1 verified; only spanned file
                                       slices are modified)
  GET  /torrents/<ih>/pieces/<n>       stream a verified piece
  GET  /volume                         volume byte accounting
  GET  /health                         liveness
"""

import hashlib
import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, unquote, parse_qs

from storage import CHUNK, Store, log
from torrentmeta import TorrentError
import bep52

MAX_TORRENT_BYTES = 32 * 1024 * 1024  # 32 MiB metainfo cap


def resolve_file(st, want):
    """Resolve a URL path tuple against a torrent's files.

    Exact ``FileMeta.path`` (the documented root-name-inclusive convention)
    wins, then the BEP-52 tree-relative path, then a leading torrent-name
    strip, then a unique suffix match. This lets block/file endpoints be
    addressed with either the service convention or the raw file-tree
    path of a canonical v2 torrent.
    """
    meta = st.meta
    for f in meta.files:
        if f.path == want:
            return f
    for f in meta.files:
        if f.tree_path and tuple(f.tree_path) == want:
            return f
    if want and want[0] == meta.name:
        tail = want[1:]
        for f in meta.files:
            if tuple(f.tree_path) == tail or f.path == tail:
                return f
    candidates = []
    for f in meta.files:
        for tp in (f.path, f.tree_path):
            if tp and len(want) <= len(tp) and tuple(tp[-len(want):]) == want:
                candidates.append(f)
                break
    uniq = {id(f): f for f in candidates}
    if len(uniq) == 1:
        return next(iter(uniq.values()))
    return None


class HttpError(Exception):
    def __init__(self, code, reason, close=False, **extra):
        self.code = code
        self.close = close
        self.payload = {"error": reason}
        self.payload.update(extra)
        super().__init__(reason)


def _json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Seedbox/1.0"
    timeout = None

    # ------------------------------------------------------------ plumbing
    def log_message(self, fmt, *args):
        log("%s %s" % (self.address_string(), fmt % args))

    @property
    def store(self):
        return self.server.store

    def _send_json(self, code, obj, close=False):
        body = _json_bytes(obj)
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, code, reason, close=False, **extra):
        payload = {"error": reason}
        payload.update(extra)
        self._send_json(code, payload, close=close)

    # ------------------------------------------------------------ dispatch
    def do_GET(self):
        self._dispatch("GET")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def _dispatch(self, method):
        try:
            self._route(method)
        except TorrentError as e:
            self._error(400, e.reason, offset=e.offset)
        except HttpError as e:
            self._send_json(e.code, e.payload, close=e.close)
        except (BrokenPipeError, ConnectionResetError):
            pass  # client went away mid-stream; stay resident
        except Exception:
            log("unhandled error:\n" + traceback.format_exc())
            try:
                self._error(500, "internal error", close=True)
            except Exception:
                pass

    def _route(self, method):
        parts = urlsplit(self.path)
        segs = [unquote(s) for s in parts.path.split("/") if s != ""]
        query = parse_qs(parts.query)

        if segs == ["health"] and method == "GET":
            return self._send_json(200, {"ok": True})
        if segs == ["volume"] and method == "GET":
            return self._send_json(200, self.store.volume_stats())
        if segs == [] and method == "GET":
            return self._send_json(200, {
                "service": "seedbox", "api": 2,
                "endpoints": ["/torrents", "/torrents/<ih>/v2",
                               "/torrents/<ih>/blocks/<b>/<path>",
                               "/volume", "/health"]})
        if segs == ["torrents"]:
            if method == "POST":
                return self._post_torrent()
            if method == "GET":
                return self._send_json(200, {"torrents": self.store.list()})
            raise HttpError(405, "method not allowed")

        if len(segs) >= 2 and segs[0] == "torrents":
            ih = segs[1].lower()
            st = self.store.get(ih)
            if st is None:
                raise HttpError(404, "unknown info_hash '%s'" % ih)
            rest = segs[2:]
            if not rest and method == "GET":
                return self._status(st, query)
            if rest == ["status"] and method == "GET":
                return self._status(st, query)
            if rest == ["torrent"] and method == "GET":
                return self._get_torrent(st)
            if rest == ["v2"] and method == "POST":
                return self._post_upgrade_v2(st, query)
            if len(rest) == 2 and rest[0] == "pieces":
                try:
                    n = int(rest[1])
                except ValueError:
                    raise HttpError(404, "bad piece index '%s'" % rest[1])
                if not (0 <= n < st.meta.num_pieces):
                    raise HttpError(404, "piece index %d out of range [0,%d)"
                                    % (n, st.meta.num_pieces))
                if method == "GET":
                    return self._get_piece(st, n)
                if method == "PUT":
                    return self._put_piece(st, n)
                raise HttpError(405, "method not allowed")
            if len(rest) >= 3 and rest[0] == "blocks":
                return self._route_block(st, rest[1], tuple(rest[2:]), method)
            if len(rest) >= 2 and rest[0] == "files":
                want = tuple(rest[1:])
                f = resolve_file(st, want)
                if f is None:
                    raise HttpError(404, "unknown file path '%s'"
                                    % "/".join(want))
                fi = f.index
                if method == "GET":
                    return self._get_file(st, fi)
                if method == "PUT":
                    return self._put_file(st, fi)
                raise HttpError(405, "method not allowed")
            raise HttpError(404, "not found")

        raise HttpError(404, "not found")

    # ------------------------------------------------------------- helpers
    def _content_length(self):
        te = self.headers.get("Transfer-Encoding")
        if te and te.strip().lower() not in ("identity",):
            raise HttpError(400, "Transfer-Encoding '%s' not supported; "
                            "use Content-Length" % te, close=True)
        cl = self.headers.get("Content-Length")
        if cl is None:
            raise HttpError(411, "Content-Length required", close=True)
        try:
            v = int(cl)
        except ValueError:
            raise HttpError(400, "invalid Content-Length", close=True)
        if v < 0:
            raise HttpError(400, "invalid Content-Length", close=True)
        return v

    def _read_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.rfile.read(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return bytes(buf)

    def _stream_body_to_tmp(self, st, prefix, expected, hasher=None):
        """Stream exactly *expected* body bytes into a tmp file.

        Returns (tmp_path, got). Constant memory regardless of *expected*.
        """
        tmp = st.new_tmp(prefix)
        got = 0
        try:
            with open(tmp, "wb") as f:
                while got < expected:
                    chunk = self.rfile.read(min(CHUNK, expected - got))
                    if not chunk:
                        break
                    f.write(chunk)
                    if hasher is not None:
                        hasher.update(chunk)
                    got += len(chunk)
                if got == expected:
                    f.flush()
                    os.fsync(f.fileno())
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return tmp, got

    # ------------------------------------------------------------- torrents
    def _post_torrent(self):
        cl = self._content_length()
        if cl == 0:
            raise HttpError(400, "empty body: expected a .torrent payload",
                            offset=0)
        if cl > MAX_TORRENT_BYTES:
            raise HttpError(413, "torrent too large: %d bytes (max %d)"
                            % (cl, MAX_TORRENT_BYTES), close=True)
        raw = self._read_exact(cl)
        if len(raw) < cl:
            raise HttpError(400, "request body truncated: got %d of %d bytes"
                            % (len(raw), cl), close=True)
        meta, created = self.store.register(raw)  # TorrentError -> 400+offset
        body = meta.summary()
        body["created"] = created
        body["reimported"] = not created
        return self._send_json(201 if created else 200, body)

    def _get_torrent(self, st):
        path = os.path.join(st.dir, "torrent")
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-bittorrent")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition",
                         'attachment; filename="%s.torrent"' % st.meta.info_hash_hex)
        self.end_headers()
        with open(path, "rb") as f:
            while True:
                d = f.read(CHUNK)
                if not d:
                    break
                self.wfile.write(d)

    # ------------------------------------------------------- v1 -> v2 upgrade
    def _post_upgrade_v2(self, st, query):
        if st.meta.version != 1:
            raise HttpError(409, "only a BEP-3 v1 torrent can be upgraded to "
                            "BEP-52 v2; this torrent is already v%d"
                            % st.meta.version)
        if not st.is_ready():
            with st.lock:
                unverified = [p for p, ok in enumerate(st.pieces_ok) if not ok]
                missing = [f.path_str for f, r in zip(st.meta.files, st.frecs)
                          if r.gen is None]
            raise HttpError(409, "v1 torrent is not ready: %d/%d pieces "
                            "verified%s"
                            % (st.verified_count(), st.meta.num_pieces,
                               ("; payload missing for: " + ", ".join(missing))
                               if missing else ""),
                            unverified_pieces=unverified[:256],
                            missing_files=missing)
        pl_raw = query.get("pl", [""])[0]
        if pl_raw == "":
            pl = bep52.MIN_PIECE_LENGTH  # 16 KiB default
        else:
            try:
                pl = int(pl_raw)
            except ValueError:
                raise HttpError(400, "invalid 'pl' query parameter '%s': "
                                "expected an integer power of two >= 16384"
                                % pl_raw)
            if pl < bep52.MIN_PIECE_LENGTH or not bep52.is_power_of_two(pl):
                raise HttpError(400, "'pl' must be a power of two >= 16384 "
                                "(16 KiB), got %d" % pl)
        meta, created = self.store.synthesize_v2(st, pl)
        body = meta.summary()
        body["created"] = created
        body["reimported"] = not created
        body["source_v1_info_hash"] = st.meta.info_hash_hex
        body["shared_payload"] = True
        return self._send_json(201 if created else 200, body)

    # --------------------------------------------------------------- status
    def _status(self, st, query):
        with st.lock:
            meta = st.meta
            ok = bytes(st.pieces_ok)  # consistent snapshot, then stream
            frecs = [(r.gen, r.uploaded) for r in st.frecs]
            verified = st.verified_count()
            file_ok = [st.file_verified(i) for i in range(len(meta.files))]
            block_snap = ([bytes(b) for b in st.block_ok]
                          if st.block_ok is not None else None)
            block_total = sum(f.block_count for f in meta.files)
            block_verified = (sum(sum(b) for b in block_snap)
                              if block_snap is not None else 0)
        want_pieces = query.get("pieces", ["1"])[0] != "0"
        want_blocks = query.get("blocks", ["0"])[0] != "0"

        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def w(b):
            self.wfile.write(b"%x\r\n" % len(b) + b + b"\r\n")

        head = {
            "info_hash": meta.info_hash_hex,
            "version": meta.version,
            "name": meta.name,
            "piece_length": meta.piece_length,
            "num_pieces": meta.num_pieces,
            "total_length": meta.total_length,
            "verified_pieces": verified,
            "complete": verified == meta.num_pieces,
        }
        if meta.version == 2:
            head.update({
                "hash_algorithm": "sha256",
                "block_size": bep52.BLOCK_SIZE,
                "total_blocks": block_total,
                "verified_blocks": block_verified,
                "blocks_complete": block_verified == block_total,
            })
        w(_json_bytes(head)[:-1])  # strip trailing '}', keep object open
        w(b',"files":[')
        for i, f in enumerate(meta.files):
            fj = {
                "index": f.index,
                "path": f.path_str,
                "length": f.length,
                "offset": f.offset,
                "uploaded": frecs[i][1],
                "generation": frecs[i][0],
                "verified": file_ok[i],
                "first_piece": st.franges[i][0],
                "last_piece": st.franges[i][1],
            }
            if meta.version == 2:
                bm = block_snap[i]
                fj.update({
                    "tree_path": "/".join(f.tree_path),
                    "blocks": f.block_count,
                    "verified_blocks": sum(bm),
                    "root": f.root.hex() if f.root else None,
                })
            w((b"," if i else b"") + _json_bytes(fj))
        w(b']')
        if want_pieces:
            w(b',"pieces":[')
            pl = meta.piece_length
            for p in range(meta.num_pieces):
                if meta.version == 2:
                    _fi, _lj, poff, plen = meta.piece_geom[p]
                    pj = {
                        "index": p,
                        "file_index": _fi,
                        "local_index": _lj,
                        "offset": poff,
                        "length": plen,
                        "sha256": meta.piece_hash(p).hex(),
                        "verified": bool(ok[p]),
                    }
                else:
                    pj = {
                        "index": p,
                        "offset": p * pl,
                        "length": min(pl, meta.total_length - p * pl),
                        "sha1": meta.piece_hash(p).hex(),
                        "verified": bool(ok[p]),
                    }
                w((b"," if p else b"") + _json_bytes(pj))
            w(b']')
        if want_blocks and meta.version == 2:
            w(b',"blocks":[')
            first = True
            for fi, f in enumerate(meta.files):
                bm = block_snap[fi]
                for b in range(f.block_count):
                    bj = {
                        "file_index": fi,
                        "path": f.path_str,
                        "index": b,
                        "offset": b * bep52.BLOCK_SIZE,
                        "length": bep52.block_length(f.length, b),
                        "verified": bool(bm[b]),
                    }
                    w((b"" if first else b",") + _json_bytes(bj))
                    first = False
            w(b']')
        w(b'}')
        self.wfile.write(b"0\r\n\r\n")

    # ---------------------------------------------------------------- files
    def _put_file(self, st, fi):
        f = st.meta.files[fi]
        cl = self._content_length()
        if cl != f.length:
            raise HttpError(
                400, "length mismatch: declared file length is %d bytes but "
                "Content-Length is %d" % (f.length, cl),
                expected=f.length, got=cl, close=True)
        tmp, got = self._stream_body_to_tmp(st, "upload", cl)
        if got != cl:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise HttpError(400, "request body truncated: got %d of %d bytes"
                            % (got, cl), expected=cl, got=got, close=True)
        result = st.commit_upload(fi, tmp)
        return self._send_json(200, result)

    def _get_file(self, st, fi):
        f = st.meta.files[fi]
        with st.lock:
            if not st.file_verified(fi):
                a, b = st.franges[fi]
                bad = [p for p in range(a, b + 1) if not st.pieces_ok[p]]
                raise HttpError(409, "file is not fully verified",
                                unverified_pieces=bad)
            try:
                fd = st.open_file_locked(fi)
            except (IOError, OSError):
                raise HttpError(409, "file data unavailable")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(f.length))
        self.send_header("Content-Disposition",
                         'attachment; filename="%s"'
                         % f.path[-1].encode("ascii", "replace").decode())
        self.end_headers()
        if fd is None:
            return  # zero-length file
        try:
            off = 0
            rem = f.length
            while rem > 0:
                d = os.pread(fd, min(CHUNK, rem), off)
                if not d:
                    break
                self.wfile.write(d)
                off += len(d)
                rem -= len(d)
        finally:
            os.close(fd)

    # ---------------------------------------------------------------- pieces
    def _put_piece(self, st, n):
        meta = st.meta
        if meta.version == 2:
            raise HttpError(400, "BEP-52 v2 torrents are repaired at the "
                            "16 KiB block level via "
                            "/torrents/<ih>/blocks/<b>/<path> with X-Proof")
        expected = meta.piece_size(n)
        cl = self._content_length()
        if cl != expected:
            raise HttpError(
                400, "length mismatch: piece %d is %d bytes but "
                "Content-Length is %d" % (n, expected, cl),
                expected=expected, got=cl, close=True)
        h = hashlib.sha1()
        tmp, got = self._stream_body_to_tmp(st, "piece", cl, hasher=h)
        if got != cl:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise HttpError(400, "request body truncated: got %d of %d bytes"
                            % (got, cl), expected=cl, got=got, close=True)
        want = meta.piece_hash(n)
        if h.digest() != want:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise HttpError(409, "sha1 mismatch for piece %d" % n,
                            expected=want.hex(), got=h.hexdigest())
        changed = st.commit_repair(n, tmp)
        return self._send_json(200, {
            "index": n, "length": expected, "sha1": want.hex(),
            "verified": True, "written": changed})

    def _get_piece(self, st, n):
        meta = st.meta
        if meta.version == 2:
            raise HttpError(404, "BEP-52 v2 pieces are Merkle layer nodes; "
                            "use /torrents/<ih>/blocks/<b>/<path> with "
                            "X-Proof")
        with st.lock:
            if not st.pieces_ok[n]:
                raise HttpError(409, "piece %d is not verified" % n)
            try:
                fds = st.open_piece_locked(n)
            except (IOError, OSError):
                raise HttpError(409, "piece %d data unavailable" % n)
        size = meta.piece_size(n)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.send_header("X-Piece-Index", str(n))
        self.send_header("X-Piece-Sha1", meta.piece_hash(n).hex())
        self.end_headers()
        try:
            for fd, foff, ln in fds:
                off = foff
                rem = ln
                while rem > 0:
                    d = os.pread(fd, min(CHUNK, rem), off)
                    if not d:
                        break
                    self.wfile.write(d)
                    off += len(d)
                    rem -= len(d)
        finally:
            for fd, _, _ in fds:
                os.close(fd)

    # ---------------------------------------------------------------- blocks
    def _route_block(self, st, bstr, want, method):
        if st.meta.version != 2:
            raise HttpError(400, "Merkle block proofs (BEP-52) are only "
                            "supported for v2 torrents")
        try:
            b = int(bstr)
        except ValueError:
            raise HttpError(404, "bad block index '%s'" % bstr)
        f = resolve_file(st, want)
        if f is None:
            raise HttpError(404, "unknown file path '%s'" % "/".join(want))
        if not (0 <= b < f.block_count):
            raise HttpError(404, "block index %d out of range [0,%d) for "
                            "'%s'" % (b, f.block_count, f.path_str))
        if method == "GET":
            return self._get_block(st, f, b)
        if method == "PUT":
            return self._put_block(st, f, b)
        raise HttpError(405, "method not allowed")

    def _proof_from_header(self):
        raw = self.headers.get("X-Proof")
        if raw is None:
            raise HttpError(409, "missing X-Proof header: send the leaf-to-"
                            "root sibling SHA-256 hashes as hex")
        try:
            return bep52.parse_proof_header(raw)
        except bep52.ProofError as e:
            raise HttpError(409, "malformed X-Proof: %s" % e)

    def _get_block(self, st, f, b):
        proof = self._proof_from_header()
        with st.lock:
            block = st.read_block_locked(f.index, b)
            root = st.trusted_root(f.index)
        if block is None:
            raise HttpError(409, "block %d of '%s' has no stored data"
                            % (b, f.path_str))
        if root is None:
            raise HttpError(409, "file '%s' has no trusted Merkle root in "
                            "the metainfo" % f.path_str)
        if not bep52.verify_block_proof(root, b, block, proof,
                                         f.block_count):
            raise HttpError(409, "X-Proof does not verify block %d of '%s' "
                            "against root %s" % (b, f.path_str, root.hex()),
                            expected_root=root.hex(), block_index=b)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(block)))
        self.send_header("X-Block-Index", str(b))
        self.send_header("X-Block-Length", str(len(block)))
        self.send_header("X-Merkle-Root", root.hex())
        self.send_header("X-Proof-Verified", "true")
        self.end_headers()
        try:
            self.wfile.write(block)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _put_block(self, st, f, b):
        expected = bep52.block_length(f.length, b)
        cl = self._content_length()
        if cl != expected:
            raise HttpError(
                400, "block grid length mismatch: block %d of '%s' is %d "
                "bytes (16 KiB grid, last block may be short) but "
                "Content-Length is %d" % (b, f.path_str, expected, cl),
                expected=expected, got=cl, block_index=b, close=True)
        proof = self._proof_from_header()
        tmp, got = self._stream_body_to_tmp(st, "block", cl)
        if got != cl:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise HttpError(400, "request body truncated: got %d of %d "
                            "block bytes (broken stream)" % (got, cl),
                            expected=cl, got=got, close=True)
        try:
            with open(tmp, "rb") as tf:
                body = tf.read(cl)
        except OSError:
            body = b""
        root = st.trusted_root(f.index)
        if root is None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise HttpError(409, "file '%s' has no trusted Merkle root in "
                            "the metainfo" % f.path_str)
        if not bep52.verify_block_proof(root, b, body, proof, f.block_count):
            try:
                os.unlink(tmp)
            except OSError:
                pass
            leaf = hashlib.sha256(body).hexdigest()
            raise HttpError(409, "block %d of '%s' failed root/proof "
                            "verification (hash mismatch): the block bytes "
                            "do not belong to Merkle root %s"
                            % (b, f.path_str, root.hex()),
                            expected_root=root.hex(),
                            leaf_sha256=leaf, block_index=b)
        changed = st.commit_block(f.index, b, tmp)
        with st.lock:
            confirmed = bool(st.block_ok[f.index][b])
        return self._send_json(200, {
            "index": b,
            "path": f.path_str,
            "length": expected,
            "root": root.hex(),
            "leaf_sha256": hashlib.sha256(body).hexdigest(),
            "proof_verified": True,
            "confirmed": confirmed,
            "written": changed,
        })


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, addr, store):
        self.store = store
        super().__init__(addr, Handler)


def make_server(host, port, store):
    return Server((host, port), store)
