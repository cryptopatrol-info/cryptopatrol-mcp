"""Zero-dependency RFC 8032 Ed25519 signing for CryptoPatrol IOC manifests."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

DEFAULT_KEY_PATH = os.getenv("IOC_SIGNING_KEY_PATH", "cryptopatrol_ed25519.key").strip() or "cryptopatrol_ed25519.key"
DB_PATH = os.getenv("DB_PATH", "cryptopatrol.db").strip() or "cryptopatrol.db"
INDICATORS_SHA256_RULE = (
    'sha256(utf8("\\n".join(non_comment_indicator_lines) + "\\n")) if count > 0 else sha256(b"")'
)
REKOR_API_BASE = (
    os.getenv("REKOR_API_BASE", "https://rekor.sigstore.dev/api/v1").strip().rstrip("/")
    or "https://rekor.sigstore.dev/api/v1"
)
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow((_D * y * y + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_B: tuple[int, int, int, int] = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _ID
    cur = pt
    k = s
    while k > 0:
        if k & 1:
            result = _point_add(result, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return result


def _point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _P - 2, _P)
    ax = (x * zinv) % _P
    ay = (y * zinv) % _P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _point_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _secret_expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")
    h = bytearray(_sha512(seed))
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return a, bytes(h[32:])


def ed25519_public_key(seed: bytes) -> bytes:
    a, _ = _secret_expand(seed)
    return _point_compress(_point_mul(a, _B))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _secret_expand(seed)
    pub = _point_compress(_point_mul(a, _B))
    r = int.from_bytes(_sha512(prefix + msg), "little") % _L
    r_bytes = _point_compress(_point_mul(r, _B))
    k = int.from_bytes(_sha512(r_bytes + pub + msg), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _point_decompress(pub)
    r_pt = _point_decompress(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % _L
    lhs = _point_compress(_point_mul(s, _B))
    rhs = _point_compress(_point_add(r_pt, _point_mul(k, a_pt)))
    return lhs == rhs


def load_or_create_seed(key_path: str = DEFAULT_KEY_PATH) -> bytes:
    env_hex = os.getenv("IOC_SIGNING_KEY_HEX", "").strip()
    if env_hex:
        seed = bytes.fromhex(env_hex)
        if len(seed) != 32:
            raise ValueError("IOC_SIGNING_KEY_HEX must decode to 32 bytes.")
        return seed

    path = Path(key_path)
    if path.is_file():
        raw = path.read_text(encoding="utf-8").strip()
        seed = bytes.fromhex(raw)
        if len(seed) != 32:
            raise ValueError(f"Signing key file {key_path} must contain 32-byte hex.")
        return seed

    seed = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(seed.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return seed


def ed25519_public_key_pem(pub: bytes) -> str:
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")
    der_b64 = base64.b64encode(_ED25519_SPKI_PREFIX + pub).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{der_b64}\n-----END PUBLIC KEY-----\n"


def _key_id_from_pub(pub: bytes) -> str:
    return "cp-ed25519-" + hashlib.sha256(pub).hexdigest()[:12]


def _get_chain_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_manifest_chain_db(db_path: str = DB_PATH) -> None:
    conn = _get_chain_conn(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ioc_manifest_chain (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                stream_key TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                key_id TEXT NOT NULL,
                indicators_sha256 TEXT NOT NULL,
                shodan_sha256 TEXT NOT NULL,
                prev_manifest_sha256 TEXT,
                manifest_sha256 TEXT NOT NULL,
                canonical_json TEXT NOT NULL,
                signature_hex TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                rekor_log_index INTEGER,
                rekor_uuid TEXT,
                rekor_integrated_time INTEGER,
                UNIQUE(stream_key, sequence)
            )
            """
        )
        cols = {
            str(r[1])
            for r in conn.execute("PRAGMA table_info(ioc_manifest_chain)").fetchall()
        }
        for col_name, col_type in (
            ("rekor_log_index", "INTEGER"),
            ("rekor_uuid", "TEXT"),
            ("rekor_integrated_time", "INTEGER"),
        ):
            if col_name not in cols:
                conn.execute(
                    f"ALTER TABLE ioc_manifest_chain ADD COLUMN {col_name} {col_type}"
                )
        conn.commit()
    finally:
        conn.close()


def _format_rekor_anchor(
    row: sqlite3.Row | dict[str, Any] | None,
    rekor_base: str = REKOR_API_BASE,
) -> dict[str, Any] | None:
    if row is None:
        return None
    uuid_val = str(row["rekor_uuid"] or "").strip() if row["rekor_uuid"] else ""
    if not uuid_val:
        return None
    return {
        "type": "sigstore_rekor",
        "log_index": row["rekor_log_index"],
        "uuid": uuid_val,
        "integrated_time": row["rekor_integrated_time"],
        "entry_url": f"{rekor_base.rstrip('/')}/log/entries/{uuid_val}",
    }


def list_manifest_chain(
    *,
    verdict: str = "confirmed_threat",
    ioc_type: str = "",
    limit: int = 20,
    db_path: str = DB_PATH,
) -> list[dict[str, Any]]:
    init_manifest_chain_db(db_path)
    verdict_param = verdict or "all"
    type_param = ioc_type or "all"
    stream_key = f"{verdict_param}:{type_param}"
    safe_limit = max(1, min(int(limit), 100))
    conn = _get_chain_conn(db_path)
    try:
        rows = conn.execute(
            """
            SELECT sequence, key_id, generated_at, indicators_sha256, shodan_sha256,
                   prev_manifest_sha256, manifest_sha256, signature_hex,
                   rekor_log_index, rekor_uuid, rekor_integrated_time
            FROM ioc_manifest_chain
            WHERE stream_key = ?
            ORDER BY sequence DESC
            LIMIT ?
            """,
            (stream_key, safe_limit),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            uuid_val = str(d.get("rekor_uuid") or "").strip()
            d["rekor_entry_url"] = (
                f"{REKOR_API_BASE}/log/entries/{uuid_val}" if uuid_val else None
            )
            out.append(d)
        return out
    finally:
        conn.close()


def get_public_key_info(
    site_url: str,
    key_path: str = DEFAULT_KEY_PATH,
) -> dict[str, Any]:
    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    base = (site_url or "https://cryptopatrol.info").rstrip("/")
    host = (urlparse(base).hostname or "cryptopatrol.info").lower()
    key_id = _key_id_from_pub(pub)
    pub_hex = pub.hex()
    pub_b64 = base64.b64encode(pub).decode("ascii")
    return {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "public_key_hex": pub_hex,
        "public_key_b64": pub_b64,
        "public_key_pem": ed25519_public_key_pem(pub),
        "issuer": base,
        "manifest_url": f"{base}/api/patrol/iocs.manifest.json",
        "chain_url": f"{base}/api/patrol/iocs.chain.json",
        "rekor_api_base": REKOR_API_BASE,
        "dns_txt_name": f"_cryptopatrol-key.{host}",
        "dns_txt_value": f"v=cp1; alg=Ed25519; kid={key_id}; pub={pub_hex}",
        "rotation_grace_days": 14,
        "keys": [
            {
                "key_id": key_id,
                "public_key_hex": pub_hex,
                "public_key_b64": pub_b64,
                "status": "active",
            }
        ],
        "key_rotation_attestation": None,
    }


def build_key_attestation(
    *,
    site_url: str,
    attester: str = "",
    note: str = "",
    key_path: str = DEFAULT_KEY_PATH,
) -> dict[str, Any]:
    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    base = (site_url or "https://cryptopatrol.info").rstrip("/")
    host = (urlparse(base).hostname or "cryptopatrol.info").lower()
    key_id = _key_id_from_pub(pub)
    pub_hex = pub.hex()
    payload: dict[str, Any] = {
        "alg": "Ed25519",
        "attester": attester,
        "dns_txt": f"_cryptopatrol-key.{host}",
        "issuer": base,
        "key_id": key_id,
        "manifest_url": f"{base}/api/patrol/iocs.manifest.json",
        "public_key_hex": pub_hex,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if note:
        payload["note"] = note
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    msg_bytes = canonical_json.encode("utf-8")
    sig = ed25519_sign(seed, msg_bytes)
    return {
        "payload": payload,
        "canonical_json": canonical_json,
        "payload_sha256": hashlib.sha256(msg_bytes).hexdigest(),
        "signature_hex": sig.hex(),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "key_id": key_id,
        "public_key_hex": pub_hex,
    }


def compute_indicators_sha256(values: list[str]) -> str:
    if not values:
        return hashlib.sha256(b"").hexdigest()
    payload = ("\n".join(values) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _format_manifest_envelope(
    *,
    manifest: dict[str, Any],
    canonical_json: str,
    manifest_sha256: str,
    key_id: str,
    pub: bytes,
    sig: bytes,
    rekor_anchor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
        "canonical_json": canonical_json,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "public_key_hex": pub.hex(),
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "signature_hex": sig.hex(),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        },
        "transparency_anchor": rekor_anchor,
    }


def build_signed_manifest(
    *,
    site_url: str,
    verdict: str,
    ioc_type: str,
    indicators: list[str],
    shodan_snapshot_summary: str = "",
    key_path: str = DEFAULT_KEY_PATH,
    db_path: str | None = DB_PATH,
) -> dict[str, Any]:
    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    key_id = _key_id_from_pub(pub)
    base = (site_url or "https://cryptopatrol.info").rstrip("/")
    verdict_param = verdict or "all"
    type_param = ioc_type or "all"
    stream_key = f"{verdict_param}:{type_param}"

    qs = f"verdict={verdict_param}" + (f"&type={ioc_type}" if ioc_type else "")
    indicators_sha = compute_indicators_sha256(indicators)
    shodan_sha = (
        hashlib.sha256(shodan_snapshot_summary.encode("utf-8")).hexdigest()
        if shodan_snapshot_summary
        else ""
    )

    next_seq = 1
    prev_hash: str | None = None
    if db_path:
        init_manifest_chain_db(db_path)
        conn = _get_chain_conn(db_path)
        try:
            prev_row = conn.execute(
                """
                SELECT sequence, key_id, indicators_sha256, shodan_sha256,
                       manifest_sha256, canonical_json, signature_hex,
                       rekor_log_index, rekor_uuid, rekor_integrated_time
                FROM ioc_manifest_chain
                WHERE stream_key = ?
                ORDER BY sequence DESC
                LIMIT 1
                """,
                (stream_key,),
            ).fetchone()
        finally:
            conn.close()

        if prev_row is not None:
            if (
                prev_row["key_id"] == key_id
                and prev_row["indicators_sha256"] == indicators_sha
                and prev_row["shodan_sha256"] == shodan_sha
                and "indicators_sha256_rule" in str(prev_row["canonical_json"] or "")
            ):
                cached_canonical = str(prev_row["canonical_json"])
                cached_manifest = json.loads(cached_canonical)
                cached_sig = bytes.fromhex(str(prev_row["signature_hex"]))
                return _format_manifest_envelope(
                    manifest=cached_manifest,
                    canonical_json=cached_canonical,
                    manifest_sha256=str(prev_row["manifest_sha256"]),
                    key_id=key_id,
                    pub=pub,
                    sig=cached_sig,
                    rekor_anchor=_format_rekor_anchor(prev_row),
                )
            next_seq = int(prev_row["sequence"]) + 1
            prev_hash = str(prev_row["manifest_sha256"])

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    manifest: dict[str, Any] = {
        "version": 2,
        "issuer": base,
        "sequence": next_seq,
        "generated_at": now_iso,
        "verdict": verdict_param,
        "type": type_param,
        "count": len(indicators),
        "indicators_sha256": indicators_sha,
        "indicators_sha256_rule": INDICATORS_SHA256_RULE,
        "shodan_sha256": shodan_sha,
        "prev_manifest_sha256": prev_hash,
        "iocs_txt_url": f"{base}/api/patrol/iocs.txt?{qs}",
    }
    canonical_json = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical_bytes = canonical_json.encode("utf-8")
    manifest_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    sig = ed25519_sign(seed, canonical_bytes)

    if db_path:
        conn = _get_chain_conn(db_path)
        try:
            try:
                conn.execute(
                    """
                    INSERT INTO ioc_manifest_chain (
                        stream_key, sequence, key_id, indicators_sha256, shodan_sha256,
                        prev_manifest_sha256, manifest_sha256, canonical_json, signature_hex, generated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        stream_key,
                        next_seq,
                        key_id,
                        indicators_sha,
                        shodan_sha,
                        prev_hash,
                        manifest_sha256,
                        canonical_json,
                        sig.hex(),
                        now_iso,
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                row = conn.execute(
                    """
                    SELECT manifest_sha256, canonical_json, signature_hex,
                           rekor_log_index, rekor_uuid, rekor_integrated_time
                    FROM ioc_manifest_chain
                    WHERE stream_key = ?
                    ORDER BY sequence DESC
                    LIMIT 1
                    """,
                    (stream_key,),
                ).fetchone()
                if row is not None:
                    r_canonical = str(row["canonical_json"])
                    return _format_manifest_envelope(
                        manifest=json.loads(r_canonical),
                        canonical_json=r_canonical,
                        manifest_sha256=str(row["manifest_sha256"]),
                        key_id=key_id,
                        pub=pub,
                        sig=bytes.fromhex(str(row["signature_hex"])),
                        rekor_anchor=_format_rekor_anchor(row),
                    )
        finally:
            conn.close()

    return _format_manifest_envelope(
        manifest=manifest,
        canonical_json=canonical_json,
        manifest_sha256=manifest_sha256,
        key_id=key_id,
        pub=pub,
        sig=sig,
        rekor_anchor=None,
    )


def _rekor_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json", "User-Agent": "cryptopatrol-ioc-signing/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (
                int(resp.status),
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read().decode("utf-8"),
            )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), hdrs, body


def _parse_rekor_entry_map(entry_map: dict[str, Any]) -> tuple[str, int | None, int | None, dict[str, Any]]:
    uuid_val = next(iter(entry_map.keys()), "")
    meta = entry_map.get(uuid_val) if uuid_val else {}
    if not isinstance(meta, dict):
        return uuid_val, None, None, {}
    log_index = meta.get("logIndex") if isinstance(meta.get("logIndex"), int) else None
    integrated_time = (
        meta.get("integratedTime") if isinstance(meta.get("integratedTime"), int) else None
    )
    decoded_body: dict[str, Any] = {}
    raw_body_b64 = meta.get("body")
    if isinstance(raw_body_b64, str) and raw_body_b64:
        try:
            decoded_body = json.loads(base64.b64decode(raw_body_b64).decode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError):
            decoded_body = {}
    return uuid_val, log_index, integrated_time, decoded_body


def anchor_manifest_to_rekor(
    *,
    verdict: str = "confirmed_threat",
    ioc_type: str = "",
    db_path: str = DB_PATH,
    key_path: str = DEFAULT_KEY_PATH,
    rekor_base: str = REKOR_API_BASE,
    timeout: float = 15.0,
) -> dict[str, Any]:
    init_manifest_chain_db(db_path)
    verdict_param = verdict or "all"
    type_param = ioc_type or "all"
    stream_key = f"{verdict_param}:{type_param}"
    base = (rekor_base or REKOR_API_BASE).rstrip("/")

    conn = _get_chain_conn(db_path)
    try:
        row = conn.execute(
            """
            SELECT id, sequence, manifest_sha256, canonical_json, signature_hex,
                   rekor_log_index, rekor_uuid, rekor_integrated_time
            FROM ioc_manifest_chain
            WHERE stream_key = ?
            ORDER BY sequence DESC
            LIMIT 1
            """,
            (stream_key,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        raise RuntimeError(
            f"No manifest exists yet for stream '{stream_key}'. Fetch /api/patrol/iocs.manifest.json first."
        )

    existing_uuid = str(row["rekor_uuid"] or "").strip() if row["rekor_uuid"] else ""
    if existing_uuid:
        return {
            "anchored": True,
            "already_anchored": True,
            "stream_key": stream_key,
            "sequence": int(row["sequence"]),
            "manifest_sha256": str(row["manifest_sha256"]),
            "rekor_log_index": row["rekor_log_index"],
            "rekor_uuid": existing_uuid,
            "rekor_integrated_time": row["rekor_integrated_time"],
            "rekor_entry_url": f"{base}/log/entries/{existing_uuid}",
        }

    seed = load_or_create_seed(key_path)
    pub = ed25519_public_key(seed)
    pem_bytes = ed25519_public_key_pem(pub).encode("utf-8")
    canonical_bytes = str(row["canonical_json"]).encode("utf-8")
    sig_bytes = bytes.fromhex(str(row["signature_hex"]))
    manifest_sha = str(row["manifest_sha256"])

    payload = {
        "apiVersion": "0.0.1",
        "kind": "rekord",
        "spec": {
            "data": {"content": base64.b64encode(canonical_bytes).decode("ascii")},
            "signature": {
                "format": "x509",
                "content": base64.b64encode(sig_bytes).decode("ascii"),
                "publicKey": {"content": base64.b64encode(pem_bytes).decode("ascii")},
            },
        },
    }

    status, headers, body = _rekor_request(
        f"{base}/log/entries",
        method="POST",
        payload=payload,
        timeout=timeout,
    )
    uuid_val = ""
    log_index: int | None = None
    integrated_time: int | None = None

    if status in (200, 201):
        entry_map = json.loads(body)
        uuid_val, log_index, integrated_time, _ = _parse_rekor_entry_map(entry_map)
    elif status == 409:
        loc = headers.get("location", "")
        if loc:
            uuid_val = loc.rstrip("/").split("/")[-1]
        if not uuid_val:
            idx_status, _, idx_body = _rekor_request(
                f"{base}/index/retrieve",
                method="POST",
                payload={"hash": f"sha256:{manifest_sha}"},
                timeout=timeout,
            )
            if idx_status == 200:
                uuids = json.loads(idx_body)
                if isinstance(uuids, list) and uuids:
                    uuid_val = str(uuids[0])
        if uuid_val:
            get_status, _, get_body = _rekor_request(
                f"{base}/log/entries/{uuid_val}",
                method="GET",
                timeout=timeout,
            )
            if get_status == 200:
                uuid_val, log_index, integrated_time, _ = _parse_rekor_entry_map(
                    json.loads(get_body)
                )
    else:
        raise RuntimeError(f"Rekor POST /log/entries failed: HTTP {status} {body[:300]}")

    if not uuid_val:
        raise RuntimeError(f"Rekor did not return an entry UUID (HTTP {status}).")

    conn = _get_chain_conn(db_path)
    try:
        conn.execute(
            """
            UPDATE ioc_manifest_chain
            SET rekor_log_index = ?, rekor_uuid = ?, rekor_integrated_time = ?
            WHERE id = ?
            """,
            (log_index, uuid_val, integrated_time, int(row["id"])),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "anchored": True,
        "already_anchored": status == 409,
        "stream_key": stream_key,
        "sequence": int(row["sequence"]),
        "manifest_sha256": manifest_sha,
        "rekor_log_index": log_index,
        "rekor_uuid": uuid_val,
        "rekor_integrated_time": integrated_time,
        "rekor_entry_url": f"{base}/log/entries/{uuid_val}",
    }


def verify_rekor_anchor(
    *,
    public_key_hex: str,
    verdict: str,
    ioc_type: str,
    manifest_sha256: str,
    current_sequence: int | None,
    chain_entries: list[dict[str, Any]],
    rekor_base: str = REKOR_API_BASE,
    timeout: float = 12.0,
) -> dict[str, Any]:
    base = (rekor_base or REKOR_API_BASE).rstrip("/")
    pub = bytes.fromhex(public_key_hex.strip().lower())
    pem_b64 = base64.b64encode(ed25519_public_key_pem(pub).encode("utf-8")).decode("ascii")

    idx_status, _, idx_body = _rekor_request(
        f"{base}/index/retrieve",
        method="POST",
        payload={"publicKey": {"format": "x509", "content": pem_b64}},
        timeout=timeout,
    )
    if idx_status != 200:
        return {
            "checked": True,
            "ok": False,
            "error": "rekor_index_error",
            "details": f"HTTP {idx_status} {idx_body[:200]}",
        }

    uuids = json.loads(idx_body)
    if not isinstance(uuids, list) or not uuids:
        return {
            "checked": True,
            "ok": True,
            "status": "no_rekor_entries_yet",
            "rekor_entries_found": 0,
        }

    # Check up to 5 newest/boundary entries (deduplicated)
    selected: list[str] = []
    for cand in (list(uuids[-5:]) + list(uuids[:5])):
        s = str(cand).strip()
        if s and s not in selected:
            selected.append(s)
        if len(selected) >= 5:
            break

    chain_hashes = {
        str(e.get("manifest_sha256") or "").strip().lower(): e
        for e in (chain_entries or [])
        if isinstance(e, dict) and e.get("manifest_sha256")
    }
    target_sha = manifest_sha256.strip().lower()
    target_verdict = (verdict or "all").strip().lower()
    target_type = (ioc_type or "all").strip().lower()

    highest_seq: int | None = None
    latest_uuid = ""
    latest_log_index: int | None = None
    matched_current = False
    matched_ancestor = False
    unknown_same_stream = False

    for u in selected:
        g_status, _, g_body = _rekor_request(f"{base}/log/entries/{u}", method="GET", timeout=timeout)
        if g_status != 200:
            continue
        uuid_val, log_index, _, decoded_body = _parse_rekor_entry_map(json.loads(g_body))
        spec = decoded_body.get("spec") if isinstance(decoded_body.get("spec"), dict) else {}
        data_obj = spec.get("data") if isinstance(spec.get("data"), dict) else {}

        entry_hash = ""
        hash_obj = data_obj.get("hash") if isinstance(data_obj.get("hash"), dict) else {}
        if hash_obj.get("value"):
            entry_hash = str(hash_obj["value"]).strip().lower()

        entry_manifest: dict[str, Any] = {}
        raw_content_b64 = data_obj.get("content")
        if isinstance(raw_content_b64, str) and raw_content_b64:
            try:
                raw_content = base64.b64decode(raw_content_b64)
                if not entry_hash:
                    entry_hash = hashlib.sha256(raw_content).hexdigest()
                parsed = json.loads(raw_content.decode("utf-8"))
                if isinstance(parsed, dict):
                    entry_manifest = parsed
            except (ValueError, TypeError, UnicodeDecodeError):
                pass

        e_verdict = str(entry_manifest.get("verdict") or "").strip().lower()
        e_type = str(entry_manifest.get("type") or "").strip().lower()
        e_seq = entry_manifest.get("sequence") if isinstance(entry_manifest.get("sequence"), int) else None

        same_stream = (
            (e_verdict == target_verdict and e_type == target_type)
            if (e_verdict and e_type)
            else (entry_hash in chain_hashes or entry_hash == target_sha)
        )
        if not same_stream:
            continue

        if e_seq is not None and (highest_seq is None or e_seq > highest_seq):
            highest_seq = e_seq
            latest_uuid = uuid_val
            latest_log_index = log_index
        elif not latest_uuid:
            latest_uuid = uuid_val
            latest_log_index = log_index

        if entry_hash == target_sha:
            matched_current = True
        elif entry_hash in chain_hashes:
            matched_ancestor = True
        else:
            unknown_same_stream = True

    if (
        highest_seq is not None
        and isinstance(current_sequence, int)
        and highest_seq > current_sequence
    ):
        return {
            "checked": True,
            "ok": False,
            "error": "rekor_rollback_detected",
            "details": f"Rekor holds sequence {highest_seq}, but server served older sequence {current_sequence}.",
            "highest_rekor_sequence": highest_seq,
            "served_sequence": current_sequence,
            "latest_rekor_uuid": latest_uuid,
            "latest_rekor_log_index": latest_log_index,
        }

    if matched_current:
        return {
            "checked": True,
            "ok": True,
            "status": "anchored_match",
            "rekor_entries_found": len(uuids),
            "highest_rekor_sequence": highest_seq,
            "latest_rekor_uuid": latest_uuid,
            "latest_rekor_log_index": latest_log_index,
        }
    if matched_ancestor:
        return {
            "checked": True,
            "ok": True,
            "status": "anchored_ancestor",
            "rekor_entries_found": len(uuids),
            "highest_rekor_sequence": highest_seq,
            "latest_rekor_uuid": latest_uuid,
            "latest_rekor_log_index": latest_log_index,
        }
    if unknown_same_stream:
        return {
            "checked": True,
            "ok": False,
            "error": "rekor_tip_not_in_chain",
            "details": "Rekor contains an entry for this stream that is absent from the served chain.",
            "rekor_entries_found": len(uuids),
            "latest_rekor_uuid": latest_uuid,
            "latest_rekor_log_index": latest_log_index,
        }
    return {
        "checked": True,
        "ok": True,
        "status": "no_stream_entries_yet",
        "rekor_entries_found": len(uuids),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoPatrol Ed25519 signing & Rekor anchoring CLI")
    parser.add_argument("--anchor", action="store_true", help="Anchor latest manifest into Sigstore Rekor")
    parser.add_argument("--show-pubkey", action="store_true", help="Print public key metadata JSON")
    parser.add_argument("--verdict", default="confirmed_threat", help="Manifest verdict stream (default: confirmed_threat)")
    parser.add_argument("--type", dest="ioc_type", default="", help="Optional IOC type filter")
    parser.add_argument("--site-url", default=os.getenv("SITE_URL", "https://cryptopatrol.info"), help="Issuer site URL")
    args = parser.parse_args()

    if not (args.anchor or args.show_pubkey):
        parser.print_help()
        return

    if args.show_pubkey:
        print(json.dumps(get_public_key_info(args.site_url), ensure_ascii=False, indent=2))
    if args.anchor:
        verdict = "" if args.verdict.strip().lower() == "all" else args.verdict.strip().lower()
        res = anchor_manifest_to_rekor(verdict=verdict, ioc_type=args.ioc_type.strip().lower(), db_path=DB_PATH)
        print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
