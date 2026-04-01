"""
seed_db.py
----------
Creates the 'inventory' database schema and populates it with sample product
data. Run this once during initial setup (setup.sh calls it automatically).

Usage:
    python3 seed_db.py
"""

import mysql.connector
import os

DB_HOST      = os.environ.get("DB_HOST",           "localhost")
DB_USER      = os.environ.get("DB_USER",           "inventory_user")
DB_PASS      = os.environ.get("DB_PASS",           "inventory_pass")
DB_NAME      = os.environ.get("DB_NAME",           "inventory")
MYSQL_ROOT   = os.environ.get("MYSQL_ROOT_PASS",   "root")

# ------------------------------------------------------------------
# Schema
# ------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS products (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(200)   NOT NULL,
    category    VARCHAR(100)   NOT NULL,
    description TEXT,
    price       DECIMAL(10,2)  NOT NULL,
    stock       INT            NOT NULL DEFAULT 0
);
"""

# ------------------------------------------------------------------
# Sample data
# ------------------------------------------------------------------
PRODUCTS = [
    ("Wireless Noise-Cancelling Headphones", "Electronics",
     "Over-ear Bluetooth headphones with 30-hour battery life and active noise cancellation.",
     79.99, 42),
    ("Mechanical Keyboard", "Electronics",
     "Tenkeyless mechanical keyboard with Cherry MX Blue switches and RGB backlighting.",
     129.99, 18),
    ("USB-C Hub (7-in-1)", "Electronics",
     "Expands a single USB-C port into HDMI, 3x USB-A, SD card reader, and 100 W PD pass-through.",
     49.99, 65),
    ("Portable Bluetooth Speaker", "Electronics",
     "Waterproof IPX7 speaker with 360-degree sound and 20-hour playtime.",
     59.99, 30),
    ("4K Webcam", "Electronics",
     "Ultra-HD webcam with built-in ring light, auto-focus, and dual noise-cancelling microphones.",
     89.99, 27),
    ("Laptop Stand (Adjustable)", "Office",
     "Aluminium stand with seven height settings, compatible with 10–17-inch laptops.",
     39.99, 55),
    ("Ergonomic Office Chair", "Office",
     "Mesh-back chair with lumbar support, adjustable armrests, and 5-year warranty.",
     299.99, 10),
    ("LED Desk Lamp", "Office",
     "Touch-controlled lamp with 5 colour temperatures, USB charging port, and flexible arm.",
     34.99, 80),
    ("Whiteboard (90x60 cm)", "Office",
     "Magnetic dry-erase whiteboard with aluminium frame and included marker tray.",
     44.99, 25),
    ("Yoga Mat (Extra Thick)", "Sports",
     "6 mm non-slip yoga mat with carry strap, available in five colours.",
     24.99, 120),
    ("Resistance Band Set", "Sports",
     "Five latex bands ranging from 5 lb to 50 lb with carry bag.",
     19.99, 200),
    ("Running Water Bottle (750 ml)", "Sports",
     "BPA-free Tritan bottle with leak-proof lid and measurement markings.",
     14.99, 150),
    ("Adjustable Dumbbell Set", "Sports",
     "Dial-select dumbbells adjustable from 2.5 kg to 24 kg — replaces 15 pairs.",
     349.99, 8),
    ("Stainless Steel Thermos (500 ml)", "Kitchen",
     "Vacuum-insulated flask keeps drinks hot 12 hours or cold 24 hours.",
     22.99, 90),
    ("Pour-Over Coffee Dripper", "Kitchen",
     "Borosilicate glass dripper with reusable stainless-steel filter.",
     28.99, 45),
    ("Cast Iron Skillet (26 cm)", "Kitchen",
     "Pre-seasoned cast iron skillet suitable for all hob types including induction.",
     39.99, 33),
    ("Bamboo Cutting Board Set", "Kitchen",
     "Set of three graduated bamboo boards with juice grooves.",
     29.99, 70),
]


def seed():
    # ---- 1. Create database and app user (connect as root) ----
    root = mysql.connector.connect(
        host=DB_HOST,
        user="root",
        password=MYSQL_ROOT,
    )
    cur = root.cursor()
    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}`")
    cur.execute(
        f"CREATE USER IF NOT EXISTS '{DB_USER}'@'localhost' "
        f"IDENTIFIED BY '{DB_PASS}'"
    )
    cur.execute(
        f"GRANT ALL PRIVILEGES ON `{DB_NAME}`.* TO '{DB_USER}'@'localhost'"
    )
    cur.execute("FLUSH PRIVILEGES")
    root.commit()
    root.close()
    print(f"[seed] Database '{DB_NAME}' and user '{DB_USER}' ready.")

    # ---- 2. Create table and insert rows ----
    conn = mysql.connector.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
    )
    cur = conn.cursor()
    cur.execute(SCHEMA)

    sql = """
        INSERT INTO products (name, category, description, price, stock)
        VALUES (%s, %s, %s, %s, %s)
    """
    for row in PRODUCTS:
        cur.execute(sql, row)

    conn.commit()
    print(f"[seed] Inserted {len(PRODUCTS)} products.")
    conn.close()


if __name__ == "__main__":
    seed()
