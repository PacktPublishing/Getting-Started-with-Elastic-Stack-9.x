# Chapter 9 — Inventory Demo Application

A small inventory store used as the baseline application for Chapter 9.
It serves a static frontend through **Nginx**, backed by a **Flask** REST API
that queries a **MySQL** database.  No search engine is involved at this stage —
that comes later in the chapter.

---

## Quick Start

### Prerequisites

The setup script uses `apt` and `systemd`, so you need a **Linux machine
running Ubuntu 22.04 or 24.04**. For the Chapter 9 exercises, use the virtual
machine described in the chapter's *Technical requirements* (Ubuntu 24.04 LTS,
at least 2 vCPUs, 4 GB RAM, and 128 GB storage, with Docker and Python
installed). The same machine later runs the MySQL connector and the Open
Crawler.

If you are on Windows, any of these will also run the application:

- **WSL 2** with an Ubuntu distro (note: `systemd` must be enabled in WSL)
- **A local VM** — VirtualBox or Hyper-V with an Ubuntu image (most reliable
  for demos)
- **A cloud VM** — e.g. an AWS EC2 instance or DigitalOcean Droplet running
  Ubuntu

### 1 — Copy the project to your Linux machine

Download or clone this repository, then copy the `Chapter09/sample-app`
folder to the Linux machine, for example with `scp`:

```bash
scp -r Chapter09/sample-app user@your-server:~/
```

If you are using WSL or a local VM, you can copy the folder directly into the
Linux filesystem, or clone the repository on the machine itself.

### 2 — Set a strong MySQL root password

Open `setup.sh` and update the `MYSQL_ROOT_PASS` variable near the top
before running it in any non-local environment:

```bash
MYSQL_ROOT_PASS="change_me_before_deploying"
```

### 3 — Run the setup script

```bash
cd ~/sample-app
chmod +x setup.sh
sudo ./setup.sh
```

The script will:

1. Install MySQL, Python 3, Nginx, and pip via `apt`.
2. Set the MySQL root password and create the `inventory` database,
   `inventory_user` account, and `products` table.
3. Insert 17 sample products across four categories.
4. Create a Python virtual environment at `/opt/inventory-api/venv` and
   install Flask + dependencies.
5. Copy the frontend files to `/var/www/inventory`.
6. Install and enable the Nginx site configuration.
7. Register and start a `systemd` service (`inventory-api`) for Flask.

When complete, the script prints the URL where the app is reachable
(`http://<server-ip>/`). Re-running the script is safe; most steps are
idempotent.

### 4 — Verify the services are running

```bash
sudo systemctl status inventory-api   # Flask — should show "active (running)"
sudo systemctl status nginx           # Nginx — should show "active (running)"
```

Open the printed URL in a browser and the store should be live.

---

## Architecture

```
Browser
  │
  ▼
Nginx (port 80)
  ├── GET /          → serves static files from /var/www/inventory
  └── GET /api/*     → reverse-proxied to Flask on localhost:5000
                              │
                              ▼
                         MySQL (port 3306)
                         database: inventory
                         table:    products
```

---

## Project Structure

```
sample-app/
├── setup.sh                 # One-shot install & configuration script
├── README.md                # This file
│
├── backend/
│   ├── app.py               # Flask REST API
│   ├── seed_db.py           # Creates schema and inserts sample data
│   └── requirements.txt     # Python dependencies
│
├── frontend/
│   ├── index.html           # Single-page application shell
│   ├── css/
│   │   └── style.css        # All styles
│   └── js/
│       └── app.js           # Fetch, render, and cart logic
│
└── nginx/
    └── nginx.conf           # Nginx server block
```

---

## API Reference

All endpoints return JSON.

| Method | Path                   | Description                                      |
|--------|------------------------|--------------------------------------------------|
| GET    | `/api/products`        | Paginated product list with optional filters     |
| GET    | `/api/products/<id>`   | Single product by ID                             |
| GET    | `/api/categories`      | List of distinct category names                  |

### Query parameters for `GET /api/products`

| Parameter  | Type    | Default | Description                                  |
|------------|---------|---------|----------------------------------------------|
| `q`        | string  | —       | Keyword search (matches name + description)  |
| `category` | string  | —       | Exact category filter                        |
| `page`     | integer | `1`     | Page number (1-based)                        |
| `per_page` | integer | `12`    | Results per page (max 100)                   |

**Example**

```
GET /api/products?q=keyboard&page=1&per_page=6
```

```json
{
  "total": 1,
  "page": 1,
  "per_page": 6,
  "pages": 1,
  "results": [
    {
      "id": 2,
      "name": "Mechanical Keyboard",
      "category": "Electronics",
      "description": "Tenkeyless mechanical keyboard ...",
      "price": "129.99",
      "stock": 18
    }
  ]
}
```

---

## Managing Services

```bash
# Flask API
sudo systemctl status  inventory-api
sudo systemctl restart inventory-api
sudo journalctl -u inventory-api -f   # live logs

# Nginx
sudo systemctl status  nginx
sudo systemctl restart nginx
sudo tail -f /var/log/nginx/error.log
```

---

## Connecting the MySQL connector

When you configure the MySQL connector in Chapter 9 and run its container on this machine (add `--network host` to the `docker run` command), use these values:

| Field | Value |
|-------|-------|
| Host | `127.0.0.1` |
| Port | `3306` |
| Username | `root` |
| Password | The `MYSQL_ROOT_PASS` you set in `setup.sh` |
| Database | `inventory` |
| Comma-separated list of tables | `*` |

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Blank page / 502 Bad Gateway | Flask is not running — `sudo systemctl restart inventory-api` |
| `Could not load products` in the UI | API unreachable; verify Nginx proxy config and Flask logs |
| MySQL authentication errors | Ensure `DB_USER`, `DB_PASS`, and `MYSQL_ROOT_PASS` match in `setup.sh` and the environment |
| Port 80 already in use | Stop the conflicting service: `sudo fuser -k 80/tcp` |

---

## Seeding the Database Manually

If you need to re-seed without running the full setup script:

```bash
sudo MYSQL_ROOT_PASS="your_root_pass" python3 backend/seed_db.py
```

> **Note:** `seed_db.py` uses `INSERT` (not `INSERT IGNORE`), so running it
> multiple times will duplicate rows.  Truncate the table first if needed:
> ```sql
> TRUNCATE TABLE inventory.products;
> ```
