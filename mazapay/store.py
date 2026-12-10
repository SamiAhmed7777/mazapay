"""SQLite store: vendors, orders/payments, audit trail.

Every state transition is appended to the audit table with a timestamp and
a JSON detail blob — the audit trail auditors (and the MIP reconciliation
step) will ask for. The audit table is enforced append-only at the database
level: BEFORE UPDATE / BEFORE DELETE triggers ABORT any mutation attempt,
so "append-only" is a property of the schema, not of caller discipline.

Orders carry the fields needed for the safety workflows:

- exported_ts     — MIP export idempotency (an order is exported to an
                    accounting session once; re-exports skip it)
- nonce           — per-disbursement unique token, embedded in the chain
                    comment so reconcile/retry can match a broadcast to its
                    intent row and duplicate sends are structurally refused
"""
import contextlib
import json
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from . import config

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vendors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    maza_address TEXT,
    notes TEXT,
    created_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,             -- 'in' (receive) | 'out' (disburse)
    vendor_id TEXT,
    ref TEXT,
    usd_amount REAL NOT NULL,
    maza_amount REAL,
    rate REAL,
    rate_source TEXT,
    address TEXT,
    status TEXT NOT NULL,
    txid TEXT,
    confirmations INTEGER DEFAULT 0,
    created_ts REAL NOT NULL,
    expires_ts REAL,
    paid_ts REAL,
    deposit_alerted_ts REAL,         -- deposit alert DELIVERED (marked after dispatch)
    confirm_alerted_ts REAL,         -- confirm alert armed atomically with the paid flip
    exported_ts REAL,
    nonce TEXT,
    export_id TEXT,
    export_state TEXT,               -- NULL | 'claimed' | 'written'
    export_lease_ts REAL,            -- claim time; stale claims are adoptable
    parent_order_id TEXT,            -- links a refund payment to its late order
    client_ip TEXT                   -- intake client IP on public orders (per-IP cap)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_nonce
    ON orders(nonce) WHERE nonce IS NOT NULL;
CREATE TABLE IF NOT EXISTS links (
    id TEXT PRIMARY KEY,             -- unguessable: secrets.token_urlsafe(16)
    usd_amount TEXT NOT NULL,        -- Decimal as string (never float)
    memo TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,            -- active | paid | deactivated | expired
    order_id TEXT,                   -- first order created through the link
    created_at TEXT NOT NULL,        -- UTC ISO
    expires_at TEXT NOT NULL,        -- created_at + MAZAPAY_LINK_TTL_DAYS
    idempotency_key TEXT UNIQUE      -- optional merchant-supplied key
);
CREATE TABLE IF NOT EXISTS sw_swaps (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL,               -- 'offer' (secret generated here) | 'accept' (hash given)
    target_chain TEXT NOT NULL,
    cp_pubkey TEXT NOT NULL,          -- counterparty claim pubkey (hex)
    refund_address TEXT NOT NULL,     -- wallet-owned MAZA P2PKH refund destination
    refund_pubkey TEXT NOT NULL,      -- wallet pubkey backing the refund branch (hex)
    secret_hash TEXT NOT NULL,        -- SHA-256 preimage hash (hex)
    secret TEXT,                      -- preimage (hex) when known
    amount TEXT NOT NULL,             -- Decimal as string (never float)
    satoshis INTEGER NOT NULL,
    redeem_hex TEXT NOT NULL,         -- HTLC redeem script
    address TEXT NOT NULL,            -- derived MAZA P2SH escrow address
    locktime INTEGER NOT NULL,        -- refund branch CLTV block height
    funding_txid TEXT,
    funding_height INTEGER,          -- block height of the funding tx (spend-scan floor)
    escrow_vout INTEGER,
    escrow_value_sat INTEGER,
    scan_height INTEGER,             -- highest height already swept for a spend
    status TEXT NOT NULL,             -- awaiting_funding | locked | claimed |
                                      -- refund_uncertain | refunded | expired_unfunded
    refund_txid TEXT,
    refund_intent_json TEXT,          -- unsigned intent recorded BEFORE broadcast
    created_ts REAL NOT NULL,
    updated_ts REAL,
    claimed_ts REAL,
    refunded_ts REAL
);
CREATE INDEX IF NOT EXISTS idx_sw_swaps_status ON sw_swaps(status);

-- Offer-role preimages between escrow creation and funding. Deliberately a
-- separate table: no API view reads it, and sw_swaps.secret stays NULL until
-- the escrow is observed on chain, so "secret not exposed before funding" is
-- still true of every surface that exists. Holding it here rather than in
-- process memory is what lets a restart between create and fund still lock the
-- swap WITH its preimage instead of stranding the escrow.
-- Retention: a hold row exists ONLY while its swap is awaiting funding.
-- It is deleted the moment the funding CAS is won (swaps._lock_from_funding)
-- or the swap is expired unfunded (swaps.expire_unfunded). No API view reads
-- this table, so no preimage ever reaches a client through it.
CREATE TABLE IF NOT EXISTS sw_swap_secrets (
    swap_id TEXT PRIMARY KEY,
    secret TEXT NOT NULL,             -- preimage (hex)
    created_ts REAL NOT NULL
);
-- The far (counterparty-chain) leg of a swap. One row per swap, keyed by
-- swap_id: the MAZA leg lives in sw_swaps, this is the escrow on BTC/LTC/DOGE
-- that uses the SAME secret hash. Nothing here is a private key -- the engine
-- never holds a foreign key, it only watches, builds unsigned spends and
-- verifies what a client signed.
CREATE TABLE IF NOT EXISTS sw_swap_foreign (
    swap_id TEXT PRIMARY KEY,
    target_chain TEXT NOT NULL,
    claim_pubkey TEXT NOT NULL,        -- OUR foreign pubkey: we claim this leg
    refund_pubkey TEXT NOT NULL,       -- counterparty's foreign pubkey
    redeem_hex TEXT NOT NULL,
    address TEXT NOT NULL,
    locktime INTEGER NOT NULL,         -- CLTV height on the FOREIGN chain
    status TEXT NOT NULL,              -- awaiting_funding|funded|claim_pending|claim_uncertain|claimed|refunded
    funding_txid TEXT,
    funding_vout INTEGER,
    funding_value_sat INTEGER,
    funding_height INTEGER,
    scan_height INTEGER,
    claim_txid TEXT,                   -- known before broadcast
    claim_address TEXT,
    created_ts REAL NOT NULL,
    updated_ts REAL NOT NULL,
    claimed_ts REAL,
    refunded_ts REAL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    entity TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT
);
-- Append-only enforcement at the schema level: any UPDATE or DELETE on the
-- audit table is ABORTed by the database itself.
CREATE TRIGGER IF NOT EXISTS audit_block_update BEFORE UPDATE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only: UPDATE refused');
END;
CREATE TRIGGER IF NOT EXISTS audit_block_delete BEFORE DELETE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only: DELETE refused');
END;
"""


def connect(db_path: Optional[str] = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        # Wait (not fail) when another handler thread holds the write lock:
        # every store call opens its own connection under the threaded
        # server, and the 5s sqlite default surfaces as spurious 500s under
        # concurrent load.
        conn.execute("PRAGMA busy_timeout=15000")
    except sqlite3.Error:  # pragma: no cover - exotic sqlite builds
        pass
    return conn


@contextlib.contextmanager
def db(db_path: Optional[str] = None):
    """Connection that COMMITS on success and always CLOSES.

    `with sqlite3.Connection` alone only manages the transaction — it never
    closes the handle, which leaks connections across a long-running server.
    """
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after v0.1 to databases created earlier."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(orders)")}
    for col, decl in (
        ("exported_ts", "REAL"),
        ("nonce", "TEXT"),
        ("export_id", "TEXT"),
        ("export_state", "TEXT"),
        ("export_lease_ts", "REAL"),
        ("parent_order_id", "TEXT"),
        ("deposit_alerted_ts", "REAL"),
        ("confirm_alerted_ts", "REAL"),
        ("client_ip", "TEXT"),
    ):
        if col not in cols:
            conn.execute(f"ALTER TABLE orders ADD COLUMN {col} {decl}")


def init_db(db_path: Optional[str] = None) -> None:
    with db(db_path) as conn:
        try:
            # WAL lets the watcher poll read while a handler thread writes
            # (rollback-journal mode would serialize them behind the file
            # lock). Tolerant: journal_mode is a persistent DB property, so
            # failures (unsupported filesystem) only cost concurrency.
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        conn.executescript(_SCHEMA)
        _migrate(conn)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def append_audit(
    conn: sqlite3.Connection,
    entity: str,
    entity_id: str,
    event: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    conn.execute(
        "INSERT INTO audit (ts, entity, entity_id, event, detail) VALUES (?,?,?,?,?)",
        (time.time(), entity, entity_id, event, json.dumps(detail or {}, sort_keys=True)),
    )


# --- vendors ----------------------------------------------------------------


def create_vendor(
    name: str, code: str, maza_address: str = "", notes: str = ""
) -> Dict[str, Any]:
    vid = _new_id("ven")
    now = time.time()
    with db() as conn:
        conn.execute(
            "INSERT INTO vendors (id, name, code, maza_address, notes, created_ts)"
            " VALUES (?,?,?,?,?,?)",
            (vid, name, code, maza_address, notes, now),
        )
        append_audit(conn, "vendor", vid, "created", {"name": name, "code": code})
    return {"id": vid, "name": name, "code": code, "maza_address": maza_address}


def get_vendor(vendor_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM vendors WHERE id=?", (vendor_id,)).fetchone()
    return dict(row) if row else None


def list_vendors() -> List[Dict[str, Any]]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM vendors ORDER BY created_ts").fetchall()
    return [dict(r) for r in rows]


# --- orders / payments -------------------------------------------------------


def create_order(
    kind: str,
    usd_amount,
    maza_amount,
    rate,
    rate_source: str,
    vendor_id: str = "",
    ref: str = "",
    address: str = "",
    initial_status: Optional[str] = None,
    nonce: Optional[str] = None,
    parent_order_id: Optional[str] = None,
    client_ip: str = "",
) -> Dict[str, Any]:
    oid = _new_id("ord" if kind == "in" else "pay")
    now = time.time()
    if initial_status:
        status = initial_status
    else:
        status = "quoted" if kind == "in" else "pending_send"
    expires = now + config.RATE_LOCK_SECONDS if kind == "in" else None
    with db() as conn:
        conn.execute(
            "INSERT INTO orders (id, kind, vendor_id, ref, usd_amount, maza_amount,"
            " rate, rate_source, address, status, created_ts, expires_ts, nonce,"
            " parent_order_id, client_ip)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                oid,
                kind,
                vendor_id,
                ref,
                float(usd_amount),
                float(maza_amount) if maza_amount is not None else None,
                float(rate) if rate is not None else None,
                rate_source,
                address,
                status,
                now,
                expires,
                nonce,
                parent_order_id,
                client_ip,
            ),
        )
        append_audit(
            conn,
            "order",
            oid,
            "created",
            {
                "kind": kind,
                "usd_amount": float(usd_amount),
                "maza_amount": float(maza_amount) if maza_amount is not None else None,
                "rate": float(rate) if rate is not None else None,
                "rate_source": rate_source,
                "status": status,
            },
        )
    created_ts = now
    result = {
        "id": oid,
        "kind": kind,
        "vendor_id": vendor_id,
        "ref": ref,
        "usd_amount": float(usd_amount),
        "maza_amount": float(maza_amount) if maza_amount is not None else None,
        "rate": float(rate) if rate is not None else None,
        "rate_source": rate_source,
        "address": address,
        "status": status,
        "txid": None,
        "confirmations": 0,
        "created_ts": created_ts,
        "expires_ts": expires,
        "paid_ts": None,
        "exported_ts": None,
        "nonce": nonce,
        "parent_order_id": parent_order_id,
        "client_ip": client_ip,
    }
    return result


def get_order(order_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    return dict(row) if row else None


def list_orders(kind: Optional[str] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
    q = "SELECT * FROM orders WHERE 1=1"
    args: List[Any] = []
    if kind:
        q += " AND kind=?"
        args.append(kind)
    if status:
        q += " AND status=?"
        args.append(status)
    q += " ORDER BY created_ts"
    with db() as conn:
        rows = conn.execute(q, args).fetchall()
    return [dict(r) for r in rows]


_ORDER_COLUMNS = {
    # Whitelist for dynamically built UPDATE column lists: a crafted dict
    # key like "status='x', vendor_id" would otherwise be valid injected
    # SQL (values are bound, keys are interpolated).
    "kind", "vendor_id", "ref", "usd_amount", "maza_amount", "rate",
    "rate_source", "address", "status", "txid", "confirmations",
    "created_ts", "expires_ts", "paid_ts", "deposit_alerted_ts",
    "confirm_alerted_ts", "exported_ts", "nonce", "export_id",
    "export_state", "export_lease_ts", "parent_order_id", "client_ip",
}


def update_order(order_id: str, fields: Dict[str, Any], event: str) -> None:
    if not fields:
        return
    unknown = [k for k in fields if k not in _ORDER_COLUMNS]
    if unknown:
        raise ValueError(f"unknown order columns: {unknown}")
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(
            f"UPDATE orders SET {cols} WHERE id=?", (*fields.values(), order_id)
        )
        append_audit(conn, "order", order_id, event, fields)


def transition(
    order_id: str,
    from_status: str,
    to_status: str,
    fields: Optional[Dict[str, Any]] = None,
    event: str = "transition",
) -> bool:
    """Atomic compare-and-set on order status.

    The UPDATE's WHERE clause carries the expected source status, so only
    one caller can win a race; losers see rowcount 0 and get False. This is
    the concurrency guard for retry/accept/refund — two concurrent callers
    can never both drive the same transition.
    """
    fields = dict(fields or {})
    unknown = [k for k in fields if k not in _ORDER_COLUMNS]
    if unknown:
        raise ValueError(f"unknown order columns: {unknown}")
    cols = ", ".join(["status=?"] + [f"{k}=?" for k in fields])
    with db() as conn:
        cur = conn.execute(
            f"UPDATE orders SET {cols} WHERE id=? AND status=?",
            (to_status, *fields.values(), order_id, from_status),
        )
        won = cur.rowcount == 1
        if won:
            append_audit(
                conn, "order", order_id, event, {"from": from_status, "to": to_status, **fields}
            )
    return won


def claim_retry(order_id: str, new_nonce: str) -> bool:
    """Atomically claim a send_failed payment for re-broadcast.

    Only one concurrent retry can win; the winner takes the row to
    pending_send with a fresh nonce, losers get False.
    """
    return transition(
        order_id,
        "send_failed",
        "pending_send",
        fields={"nonce": new_nonce},
        event="retry_claimed",
    )


def mark_expired_stale(now: Optional[float] = None) -> int:
    """Expire 'quoted'/'awaiting' inbound orders past their quote expiry."""
    now = now if now is not None else time.time()
    with db() as conn:
        cur = conn.execute(
            "UPDATE orders SET status='expired'"
            " WHERE kind='in' AND status IN ('quoted','awaiting') AND expires_ts IS NOT NULL"
            " AND expires_ts < ?",
            (now,),
        )
        n = cur.rowcount
        if n:
            append_audit(conn, "order", "*", "expired_stale", {"count": n})
    return n


def pending_inbound() -> List[Dict[str, Any]]:
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM orders WHERE kind='in' AND status IN ('quoted','awaiting')"
        ).fetchall()
    return [dict(r) for r in rows]


def count_awaiting(client_ip: Optional[str] = None) -> int:
    """Open (quoted/awaiting) inbound orders — globally or for one client IP.

    Backs the H-2 application caps on public order creation: an anonymous
    flood can no longer grow the wallet keypool, the watcher scan set, and
    the store without bound, because awaiting slots are finite.
    """
    q = "SELECT COUNT(*) AS n FROM orders WHERE kind='in' AND status IN ('quoted','awaiting')"
    args: List[Any] = []
    if client_ip is not None:
        q += " AND client_ip=?"
        args.append(client_ip)
    with db() as conn:
        row = conn.execute(q, args).fetchone()
    return int(row["n"]) if row else 0


def expired_inbound() -> List[Dict[str, Any]]:
    """Expired inbound orders that still own a chain address.

    The watcher keeps watching these for late payments instead of dropping
    them: funds that arrive at an expired order's address are real money in
    a wallet the bridge controls, so they move to the 'late_paid'
    reconciliation state rather than being forgotten.
    """
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM orders WHERE kind='in' AND status='expired'"
            " AND address IS NOT NULL AND address != ''"
        ).fetchall()
    return [dict(r) for r in rows]


def orders_unexported(kind: str, statuses: List[str]) -> List[Dict[str, Any]]:
    placeholders = ", ".join("?" for _ in statuses)
    with db() as conn:
        rows = conn.execute(
            f"SELECT * FROM orders WHERE kind=? AND status IN ({placeholders})"
            " AND export_state IS NULL ORDER BY created_ts",
            (kind, *statuses),
        ).fetchall()
    return [dict(r) for r in rows]


def mark_exported(order_ids: List[str], export_id: str) -> None:
    if not order_ids:
        return
    now = time.time()
    placeholders = ", ".join("?" for _ in order_ids)
    with db() as conn:
        conn.execute(
            f"UPDATE orders SET exported_ts=?, export_state='written' WHERE id IN ({placeholders})",
            (now, *order_ids),
        )
        append_audit(
            conn,
            "order",
            "*",
            "exported_to_mip",
            {"export_id": export_id, "count": len(order_ids)},
        )


# --- export claim machinery (crash-safe, concurrency-safe) -------------------


def pending_claim(kind: str, adopt_after_seconds: int = 0) -> Optional[str]:
    """Export id of a STALE claimed-but-never-written session (crash recovery).

    Matches claimed rows of the kind regardless of current status (a row
    whose status left the export set while claimed must still surface its
    session so the next run adopts and releases it). Adoption requires the
    claim's lease to be older than adopt_after_seconds: a LIVE exporter's
    fresh lease is never stolen by a concurrent run — that is what makes
    the recovery path race-free. Rows claimed by a crashed run are
    recoverable after the grace period.
    """
    cutoff = time.time() - max(0, int(adopt_after_seconds))
    with db() as conn:
        row = conn.execute(
            "SELECT export_id FROM orders WHERE export_state='claimed'"
            " AND kind=? AND export_id IS NOT NULL"
            " AND (export_lease_ts IS NULL OR export_lease_ts < ?)"
            " LIMIT 1",
            (kind, cutoff),
        ).fetchone()
    return row["export_id"] if row else None


def adopt_stale_claim(kind: str, adopt_after_seconds: int = 0) -> Optional[str]:
    """Atomically adopt a stale export SESSION — all its rows at once.

    A session may span several claimed rows. Selecting one row and renewing
    only it would let two recovery workers each renew DIFFERENT rows of the
    same session and both claim the recovery. So: select a candidate
    session by its stale-row count, then renew the lease on the ENTIRE
    session with one UPDATE whose WHERE re-checks staleness, and require
    the rowcount to equal the stale-row count seen at selection. If another
    worker renewed any row of the session in between, the rowcount will not
    match and this worker loses (returns None) — exactly one worker can
    recover a session, even under concurrency.
    """
    now = time.time()
    cutoff = now - max(0, int(adopt_after_seconds))
    stale_expr = "(export_lease_ts IS NULL OR export_lease_ts < ?)"
    with db() as conn:
        row = conn.execute(
            f"SELECT export_id, COUNT(*) AS n FROM orders"
            f" WHERE export_state='claimed' AND kind=? AND export_id IS NOT NULL AND {stale_expr}"
            f" GROUP BY export_id ORDER BY MIN(created_ts) LIMIT 1",
            (kind, cutoff),
        ).fetchone()
        if not row:
            return None
        export_id, stale_count = row["export_id"], row["n"]
        cur = conn.execute(
            f"UPDATE orders SET export_lease_ts=?"
            f" WHERE export_id=? AND export_state='claimed' AND {stale_expr}",
            (now, export_id, cutoff),
        )
        if cur.rowcount != stale_count:
            # another recovery worker renewed (part of) this session between
            # our SELECT and UPDATE — they own the recovery, we lose
            return None
        append_audit(
            conn,
            "order",
            "*",
            "export_claim_adopted",
            {"export_id": export_id, "rows": stale_count},
        )
    return export_id


def claim_unexported(kind: str, statuses: List[str], export_id: str) -> List[Dict[str, Any]]:
    """Atomically claim the currently unclaimed rows for an export session.

    A single UPDATE statement flips export_state NULL -> 'claimed' with this
    session's export_id and a fresh lease, so concurrent exporters partition
    the rows between them and no row is ever claimed twice. An ADOPTED
    stale session (same export_id, aged lease) is completed; claimed rows
    whose status left the export set (e.g. a claimed late_paid order
    refunded meanwhile) are released back to NULL so they are never
    exported against their current state.
    """
    placeholders = ", ".join("?" for _ in statuses)
    with db() as conn:
        conn.execute(
            f"UPDATE orders SET export_state='claimed', export_id=?, export_lease_ts=?"
            f" WHERE kind=? AND status IN ({placeholders}) AND export_state IS NULL",
            (export_id, time.time(), kind, *statuses),
        )
        conn.execute(
            f"UPDATE orders SET export_state=NULL, export_id=NULL, export_lease_ts=NULL"
            f" WHERE export_id=? AND export_state='claimed' AND status NOT IN ({placeholders})",
            (export_id, *statuses),
        )
        rows = conn.execute(
            "SELECT * FROM orders WHERE export_id=? AND export_state='claimed'"
            " ORDER BY created_ts",
            (export_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def finalize_export(export_id: str) -> int:
    """Mark a claimed session as written (single transaction)."""
    with db() as conn:
        cur = conn.execute(
            "UPDATE orders SET export_state='written', exported_ts=?"
            " WHERE export_id=? AND export_state='claimed'",
            (time.time(), export_id),
        )
        n = cur.rowcount
        if n:
            append_audit(
                conn, "order", "*", "exported_to_mip", {"export_id": export_id, "count": n}
            )
    return n


# --- payment links -------------------------------------------------------------
# A link is a front door to the existing order machinery: it stores a USD
# amount + memo, and a buyer checkout creates a REAL order via the existing
# create_order path. Timestamps are UTC ISO strings (same-format ISO sorts
# lexicographically, so expiry comparisons are plain string comparisons).


_LINK_COLUMNS = {
    # Whitelist for dynamically built UPDATE column lists, same rule as
    # _ORDER_COLUMNS: values are bound, keys are interpolated.
    "usd_amount", "memo", "status", "order_id", "expires_at", "idempotency_key",
}


def insert_link(link: Dict[str, Any]) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO links (id, usd_amount, memo, status, order_id,"
            " created_at, expires_at, idempotency_key) VALUES (?,?,?,?,?,?,?,?)",
            (
                link["id"],
                link["usd_amount"],
                link["memo"],
                link["status"],
                link.get("order_id"),
                link["created_at"],
                link["expires_at"],
                link.get("idempotency_key"),
            ),
        )
        append_audit(
            conn,
            "link",
            link["id"],
            "created",
            {"usd_amount": link["usd_amount"], "memo": link["memo"]},
        )


def get_link(link_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM links WHERE id=?", (link_id,)).fetchone()
    return dict(row) if row else None


def get_link_by_idempotency_key(key: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM links WHERE idempotency_key=?", (key,)).fetchone()
    return dict(row) if row else None


def list_links() -> List[Dict[str, Any]]:
    with db() as conn:
        rows = conn.execute("SELECT * FROM links ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def update_link(link_id: str, fields: Dict[str, Any], event: str) -> None:
    if not fields:
        return
    unknown = [k for k in fields if k not in _LINK_COLUMNS]
    if unknown:
        raise ValueError(f"unknown link columns: {unknown}")
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(
            f"UPDATE links SET {cols} WHERE id=?", (*fields.values(), link_id)
        )
        append_audit(conn, "link", link_id, event, fields)


def set_link_order(link_id: str, order_id: str) -> bool:
    """Bind the FIRST checkout's order to the link (compare-and-set on
    order_id IS NULL): repeated checkouts never clobber the binding."""
    with db() as conn:
        cur = conn.execute(
            "UPDATE links SET order_id=? WHERE id=? AND order_id IS NULL",
            (order_id, link_id),
        )
        won = cur.rowcount == 1
        if won:
            append_audit(conn, "link", link_id, "order_attached", {"order_id": order_id})
    return won


def flip_link_status(
    link_id: str, from_statuses: Tuple[str, ...], to_status: str, event: str = "transition"
) -> bool:
    """Atomic compare-and-set on link status (same guard as store.transition):
    only one caller wins a race; losers see rowcount 0 and get False."""
    placeholders = ", ".join("?" for _ in from_statuses)
    with db() as conn:
        cur = conn.execute(
            f"UPDATE links SET status=? WHERE id=? AND status IN ({placeholders})",
            (to_status, link_id, *from_statuses),
        )
        won = cur.rowcount == 1
        if won:
            append_audit(conn, "link", link_id, event, {"to": to_status})
    return won


# --- atomic swaps ------------------------------------------------------------
# The swap engine never trusts a caller to describe its own escrow: the
# redeem script, address and locktime are written once at creation and every
# later write goes through swap_transition's compare-and-set, so two racing
# reconcilers can never both drive a swap to refunded or both claim it.

_SWAP_COLUMNS = frozenset(
    {
        "role", "target_chain", "cp_pubkey", "refund_address", "refund_pubkey",
        "secret_hash", "secret", "amount", "satoshis", "redeem_hex", "address",
        "locktime", "funding_txid", "funding_height", "escrow_vout",
        "escrow_value_sat", "scan_height", "status", "refund_txid",
        "refund_intent_json", "created_ts", "updated_ts", "claimed_ts",
        "refunded_ts",
    }
)


def create_swap(fields: Dict[str, Any]) -> Dict[str, Any]:
    unknown = [k for k in fields if k not in _SWAP_COLUMNS]
    if unknown:
        raise ValueError(f"unknown swap columns: {unknown}")
    row = dict(fields)
    row.setdefault("created_ts", time.time())
    row.setdefault("status", "awaiting_funding")
    swap_id = _new_id("swp")
    cols = ", ".join(["id"] + list(row))
    marks = ", ".join("?" for _ in range(len(row) + 1))
    with db() as conn:
        conn.execute(
            f"INSERT INTO sw_swaps ({cols}) VALUES ({marks})",
            (swap_id, *row.values()),
        )
        append_audit(conn, "swap", swap_id, "created", {"status": row["status"]})
    return get_swap(swap_id)  # type: ignore[return-value]


def get_swap(swap_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute("SELECT * FROM sw_swaps WHERE id=?", (swap_id,)).fetchone()
    return dict(row) if row else None


def list_swaps(status: Optional[str] = None) -> List[Dict[str, Any]]:
    with db() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM sw_swaps WHERE status=? ORDER BY created_ts DESC", (status,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM sw_swaps ORDER BY created_ts DESC").fetchall()
    return [dict(r) for r in rows]


def update_swap(swap_id: str, fields: Dict[str, Any], event: str) -> None:
    """Non-status field write (scan cursors, funding facts). Audited."""
    if not fields:
        return
    unknown = [k for k in fields if k not in _SWAP_COLUMNS]
    if unknown:
        raise ValueError(f"unknown swap columns: {unknown}")
    fields = {**fields, "updated_ts": time.time()}
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(f"UPDATE sw_swaps SET {cols} WHERE id=?", (*fields.values(), swap_id))
        append_audit(conn, "swap", swap_id, event, fields)


def swap_transition(
    swap_id: str,
    from_statuses: Tuple[str, ...],
    to_status: str,
    fields: Optional[Dict[str, Any]] = None,
    event: str = "transition",
) -> bool:
    """Atomic compare-and-set on swap status across a SET of source states.

    Accepting a tuple (not a single status) is deliberate: a swap that is
    either 'locked' or already 'refund_uncertain' must still be drivable to
    'refunded' by exactly one caller.
    """
    fields = dict(fields or {})
    unknown = [k for k in fields if k not in _SWAP_COLUMNS]
    if unknown:
        raise ValueError(f"unknown swap columns: {unknown}")
    fields["updated_ts"] = time.time()
    cols = ", ".join(["status=?"] + [f"{k}=?" for k in fields])
    placeholders = ", ".join("?" for _ in from_statuses)
    with db() as conn:
        cur = conn.execute(
            f"UPDATE sw_swaps SET {cols} WHERE id=? AND status IN ({placeholders})",
            (to_status, *fields.values(), swap_id, *from_statuses),
        )
        won = cur.rowcount == 1
        if won:
            append_audit(
                conn,
                "swap",
                swap_id,
                event,
                {"from": list(from_statuses), "to": to_status, **fields},
            )
    return won


def swap_secret_put(swap_id: str, secret_hex: str) -> None:
    """Hold an offer-role preimage durably until the escrow is funded.

    The audit row records that a secret is held, never the secret itself.
    """
    with db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO sw_swap_secrets (swap_id, secret, created_ts)"
            " VALUES (?,?,?)",
            (swap_id, secret_hex, time.time()),
        )
        append_audit(conn, "swap", swap_id, "secret_held", {})


def swap_secret_peek(swap_id: str) -> Optional[str]:
    """Read the held preimage without removing it (a lost CAS must not eat it)."""
    with db() as conn:
        row = conn.execute(
            "SELECT secret FROM sw_swap_secrets WHERE swap_id=?", (swap_id,)
        ).fetchone()
    return row["secret"] if row else None


def swap_secret_delete(swap_id: str) -> None:
    with db() as conn:
        conn.execute("DELETE FROM sw_swap_secrets WHERE swap_id=?", (swap_id,))
        append_audit(conn, "swap", swap_id, "secret_released", {})


def swaps_needing_watch() -> List[Dict[str, Any]]:
    """Swaps the reconciler must keep scanning: funded and not yet terminal."""
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM sw_swaps WHERE status IN"
            " ('locked','refund_uncertain','refund_signing','funding_reserved')"
            " ORDER BY created_ts ASC"
        ).fetchall()
    return [dict(r) for r in rows]


# --- far (counterparty-chain) leg -------------------------------------------
# Same discipline as sw_swaps: identity fields (redeem script, address,
# locktime) are written once at attach time, and every later status change is a
# compare-and-set so two reconcilers can never both claim one far leg.

_FOREIGN_COLUMNS = frozenset(
    {
        "swap_id", "target_chain", "claim_pubkey", "refund_pubkey", "redeem_hex",
        "address", "locktime", "status", "funding_txid", "funding_vout",
        "funding_value_sat", "funding_height", "scan_height", "claim_txid",
        "claim_address", "created_ts", "updated_ts", "claimed_ts", "refunded_ts",
    }
)


def foreign_create(fields: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Attach a far leg. Returns None when the swap already has one."""
    unknown = [k for k in fields if k not in _FOREIGN_COLUMNS]
    if unknown:
        raise ValueError(f"unknown foreign-leg columns: {unknown}")
    row = dict(fields)
    now = time.time()
    row.setdefault("created_ts", now)
    row.setdefault("updated_ts", now)
    row.setdefault("status", "awaiting_funding")
    cols = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    with db() as conn:
        cur = conn.execute(
            f"INSERT OR IGNORE INTO sw_swap_foreign ({cols}) VALUES ({marks})",
            tuple(row.values()),
        )
        if cur.rowcount != 1:
            return None
        append_audit(conn, "swap_foreign", row["swap_id"], "attached", {"status": row["status"]})
    return foreign_get(row["swap_id"])


def foreign_get(swap_id: str) -> Optional[Dict[str, Any]]:
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM sw_swap_foreign WHERE swap_id=?", (swap_id,)
        ).fetchone()
    return dict(row) if row else None


def foreign_update(swap_id: str, fields: Dict[str, Any], event: str) -> None:
    """Non-status write (scan cursors, funding facts). Audited."""
    if not fields:
        return
    unknown = [k for k in fields if k not in _FOREIGN_COLUMNS]
    if unknown:
        raise ValueError(f"unknown foreign-leg columns: {unknown}")
    fields = {**fields, "updated_ts": time.time()}
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(
            f"UPDATE sw_swap_foreign SET {cols} WHERE swap_id=?", (*fields.values(), swap_id)
        )
        append_audit(conn, "swap_foreign", swap_id, event, fields)


def foreign_transition(
    swap_id: str,
    from_statuses: Tuple[str, ...],
    to_status: str,
    fields: Optional[Dict[str, Any]] = None,
    event: str = "transition",
) -> bool:
    """Atomic compare-and-set on far-leg status across a SET of source states."""
    fields = dict(fields or {})
    unknown = [k for k in fields if k not in _FOREIGN_COLUMNS]
    if unknown:
        raise ValueError(f"unknown foreign-leg columns: {unknown}")
    fields["updated_ts"] = time.time()
    cols = ", ".join(["status=?"] + [f"{k}=?" for k in fields])
    placeholders = ", ".join("?" for _ in from_statuses)
    with db() as conn:
        cur = conn.execute(
            f"UPDATE sw_swap_foreign SET {cols} WHERE swap_id=? AND status IN ({placeholders})",
            (to_status, *fields.values(), swap_id, *from_statuses),
        )
        won = cur.rowcount == 1
        if won:
            append_audit(
                conn,
                "swap_foreign",
                swap_id,
                event,
                {"from": list(from_statuses), "to": to_status, **fields},
            )
    return won


def foreign_legs_needing_watch() -> List[Dict[str, Any]]:
    """Far legs the reconciler must keep scanning: attached and not terminal."""
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM sw_swap_foreign WHERE status IN"
            " ('awaiting_funding','funded','claim_pending','claim_uncertain')"
            " ORDER BY created_ts ASC"
        ).fetchall()
    return [dict(r) for r in rows]
