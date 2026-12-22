"""Database schema, connection helper, and initial demo seed for SecureShop."""

import argparse
import os
import sqlite3
from argon2 import PasswordHasher

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "instance", "secureshop.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'catalog_admin', 'user_admin')),
    credit INTEGER NOT NULL DEFAULT 0 CHECK (credit >= 0),
    is_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (is_confirmed IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_logins INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until INTEGER,
    otp_hash TEXT,
    otp_expires INTEGER,
    otp_attempts INTEGER NOT NULL DEFAULT 0 CHECK (otp_attempts >= 0)
);

CREATE TABLE IF NOT EXISTS email_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1))
);

CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    price INTEGER NOT NULL CHECK (price > 0),
    stock INTEGER NOT NULL CHECK (stock >= 0),
    image TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
);

CREATE TABLE IF NOT EXISTS coupons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE COLLATE NOCASE,
    type TEXT NOT NULL CHECK (type IN ('percent', 'fixed')),
    value INTEGER NOT NULL CHECK (value > 0 AND (type != 'percent' OR value <= 100)),
    owner_user_id INTEGER REFERENCES users(id),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PAID', 'CONFIRMED')),
    subtotal INTEGER NOT NULL CHECK (subtotal >= 0),
    discount INTEGER NOT NULL CHECK (discount >= 0),
    total INTEGER NOT NULL CHECK (total >= 0),
    checkout_token TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    name TEXT NOT NULL,
    unit_price INTEGER NOT NULL CHECK (unit_price > 0),
    quantity INTEGER NOT NULL CHECK (quantity > 0)
);

CREATE TABLE IF NOT EXISTS coupon_redemptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    coupon_id INTEGER NOT NULL REFERENCES coupons(id),
    order_id INTEGER NOT NULL REFERENCES orders(id),
    UNIQUE (user_id, coupon_id)
);

CREATE TABLE IF NOT EXISTS newsletter (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    ip TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""

SEED_USERS = [
    (
        "user@secureshop.test",
        "User#Pass2026",
        "Alice Mansour",
        "14 El-Tahrir St, Cairo",
        "+201001112233",
        "user",
        500000,
    ),
    (
        "bob@secureshop.test",
        "Bob#Pass2026",
        "Bob Hassan",
        "28 Zamalek Corniche, Cairo",
        "+201004445566",
        "user",
        100000,
    ),
    (
        "catalog@secureshop.test",
        "Catalog#Pass2026",
        "Nadia Farouk",
        "SecureShop Operations, Cairo",
        "+201007778899",
        "catalog_admin",
        0,
    ),
    (
        "useradmin@secureshop.test",
        "UserAdmin#Pass2026",
        "Tariq Adel",
        "SecureShop Governance, Cairo",
        "+201009990011",
        "user_admin",
        0,
    ),
]

SEED_PRODUCTS = [
    (
        "Studio Wireless Headphones",
        "Active noise-cancelling over-ear headphones with 35-hour battery life and USB-C fast charging.",
        "Audio",
        185000,
        14,
        "studio-headphones.svg",
    ),
    (
        "Compact USB Condenser Microphone",
        "Cardioid desktop microphone for clear voice calls, lectures, and podcasts with a mute switch.",
        "Audio",
        92000,
        20,
        "usb-microphone.svg",
    ),
    (
        "Portable Bluetooth Speaker",
        "Water-resistant woven speaker delivering balanced room-filling sound for desk and travel use.",
        "Audio",
        68000,
        18,
        "bluetooth-speaker.svg",
    ),
    (
        "Mechanical Compact Keyboard",
        "Tactile 75% anodized keyboard with hot-swappable switches and durable double-shot PBT keycaps.",
        "Accessories",
        145000,
        10,
        "mechanical-keyboard.svg",
    ),
    (
        "Ergonomic Vertical Mouse",
        "Contoured wireless mouse designed to reduce wrist strain during long study and coding sessions.",
        "Accessories",
        54000,
        25,
        "vertical-mouse.svg",
    ),
    (
        "Aluminum USB-C Multiport Hub",
        "Seven-in-one metal hub featuring 4K HDMI output, 100W power delivery, and gigabit Ethernet.",
        "Accessories",
        49000,
        22,
        "usbc-hub.svg",
    ),
    (
        "Adjustable Laptop Stand",
        "Foldable ventilated aluminum stand that elevates laptops to comfortable eye level on any desk.",
        "Workspace",
        38000,
        30,
        "laptop-stand.svg",
    ),
    (
        "LED Architect Desk Lamp",
        "Flicker-free task lamp with adjustable warm-to-daylight color temperature and anti-glare shade.",
        "Workspace",
        61000,
        16,
        "desk-lamp.svg",
    ),
]

SEED_COUPONS = [
    ("SAVE10", "percent", 10, None),
    ("WELCOME50", "fixed", 5000, None),
]


def get_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection configured for explicit transactions and foreign keys."""
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    # isolation_level=None disables implicit autocommit magic so transactions are explicit.
    conn = sqlite3.connect(db_path, timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all database tables and constraints if they do not exist."""
    conn.executescript(SCHEMA_SQL)


def seed_data(conn: sqlite3.Connection) -> None:
    """Populate demo users, products, and coupons inside an explicit transaction."""
    hasher = PasswordHasher()
    conn.execute("BEGIN IMMEDIATE")
    try:
        for email, password, full_name, address, phone, role, credit in SEED_USERS:
            pw_hash = hasher.hash(password)
            conn.execute(
                """
                INSERT INTO users (email, password_hash, full_name, address, phone, role, credit, is_confirmed, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1)
                """,
                (email, pw_hash, full_name, address, phone, role, credit),
            )

        for name, description, category, price, stock, image in SEED_PRODUCTS:
            conn.execute(
                """
                INSERT INTO products (name, description, category, price, stock, image, is_active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (name, description, category, price, stock, image),
            )

        for code, coupon_type, value, owner_id in SEED_COUPONS:
            conn.execute(
                """
                INSERT INTO coupons (code, type, value, owner_user_id, is_active)
                VALUES (?, ?, ?, ?, 1)
                """,
                (code, coupon_type, value, owner_id),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def ensure_database(db_path: str = DEFAULT_DB_PATH) -> None:
    """Create and seed the database automatically when the file does not exist."""
    if os.path.exists(db_path):
        return
    conn = get_connection(db_path)
    try:
        init_schema(conn)
        seed_data(conn)
    finally:
        conn.close()


def reset_database(db_path: str = DEFAULT_DB_PATH) -> None:
    """Remove any existing database file, recreate the schema, and reseed demo data."""
    for suffix in ("", "-wal", "-shm"):
        target = db_path + suffix
        if os.path.exists(target):
            os.remove(target)
    conn = get_connection(db_path)
    try:
        init_schema(conn)
        seed_data(conn)
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Initialize or reset the SecureShop SQLite database.")
    parser.add_argument("--reset", action="store_true", help="Delete and recreate the database with seed data.")
    parser.add_argument("--db", default=DEFAULT_DB_PATH, help="Path to SQLite database file.")
    args = parser.parse_args()

    if args.reset:
        reset_database(args.db)
        print(f"Database reset and seeded at: {args.db}")
    else:
        ensure_database(args.db)
        print(f"Database ready at: {args.db}")
