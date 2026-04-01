"""
app.py
------
Flask REST API for the inventory demo.  All data is read directly from MySQL;
no search engine is involved at this stage.

Endpoints
---------
GET  /api/products              List / search products.
                                Query params:
                                  q          – keyword filter (LIKE match on name + description)
                                  category   – exact category filter
                                  page       – 1-based page number (default 1)
                                  per_page   – results per page (default 12)
GET  /api/products/<id>         Fetch a single product by ID.
GET  /api/categories            Return distinct category names.
"""

import os
import mysql.connector
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # allow the Nginx-served frontend to call the API

# ------------------------------------------------------------------
# Database connection
# ------------------------------------------------------------------
DB_CONFIG = {
    "host":     os.environ.get("DB_HOST", "localhost"),
    "user":     os.environ.get("DB_USER", "inventory_user"),
    "password": os.environ.get("DB_PASS", "inventory_pass"),
    "database": os.environ.get("DB_NAME", "inventory"),
}


def get_db():
    """Return a fresh MySQL connection."""
    return mysql.connector.connect(**DB_CONFIG)


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------
def row_to_dict(cursor, row):
    """Convert a row tuple to a dict using the cursor's column names."""
    return dict(zip([col[0] for col in cursor.description], row))


# ------------------------------------------------------------------
# Routes
# ------------------------------------------------------------------
@app.route("/api/products")
def list_products():
    q        = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    page     = max(1, int(request.args.get("page", 1)))
    per_page = max(1, min(int(request.args.get("per_page", 12)), 100))
    offset   = (page - 1) * per_page

    where_clauses = []
    params        = []

    if q:
        where_clauses.append("(name LIKE %s OR description LIKE %s)")
        params += [f"%{q}%", f"%{q}%"]

    if category:
        where_clauses.append("category = %s")
        params.append(category)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    conn = get_db()
    cur  = conn.cursor()

    # Total count for pagination metadata
    cur.execute(f"SELECT COUNT(*) FROM products {where_sql}", params)
    total = cur.fetchone()[0]

    # Paginated results
    cur.execute(
        f"SELECT * FROM products {where_sql} ORDER BY id LIMIT %s OFFSET %s",
        params + [per_page, offset],
    )
    rows = [row_to_dict(cur, r) for r in cur.fetchall()]

    conn.close()

    return jsonify({
        "total":    total,
        "page":     page,
        "per_page": per_page,
        "pages":    max(1, -(-total // per_page)),  # ceiling division
        "results":  rows,
    })


@app.route("/api/products/<int:product_id>")
def get_product(product_id):
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT * FROM products WHERE id = %s", (product_id,))
    row = cur.fetchone()
    conn.close()

    if row is None:
        return jsonify({"error": "Product not found"}), 404

    return jsonify(row_to_dict(cur, row))


@app.route("/api/categories")
def list_categories():
    conn = get_db()
    cur  = conn.cursor()
    cur.execute("SELECT DISTINCT category FROM products ORDER BY category")
    categories = [r[0] for r in cur.fetchall()]
    conn.close()
    return jsonify(categories)


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
