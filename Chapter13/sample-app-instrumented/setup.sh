#!/usr/bin/env bash
# =============================================================================
# setup.sh
# Inventory Demo — one-shot setup script for Ubuntu 22.04 / 24.04
#
# What this script does
# ---------------------
#  1. Updates apt and installs system packages (MySQL, Python 3, Nginx).
#  2. Secures MySQL and seeds the inventory database.
#  3. Creates a Python virtual environment and installs Flask dependencies.
#  4. Copies the frontend files to the Nginx document root.
#  5. Installs the Nginx site configuration and enables the site.
#  6. Installs and enables a systemd service so Flask starts on boot.
#  7. Starts everything and prints a summary.
#
# Usage
# -----
#  chmod +x setup.sh
#  sudo ./setup.sh
#
# Re-running is safe; most steps are idempotent.
# =============================================================================

set -euo pipefail

# ── Colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ── Root check ────────────────────────────────────────────────────────────────
[[ $EUID -eq 0 ]] || error "Please run as root: sudo ./setup.sh"

# ── Paths (edit these if you move the project) ────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
FRONTEND_DIR="$SCRIPT_DIR/frontend"
NGINX_CONF="$SCRIPT_DIR/nginx/nginx.conf"
WEB_ROOT="/var/www/inventory"
VENV_DIR="/opt/inventory-api/venv"
APP_DIR="/opt/inventory-api"
SERVICE_FILE="/etc/systemd/system/inventory-api.service"
NGINX_SITE="/etc/nginx/sites-available/inventory"

# ── APM Server (Chapter 13): replace <apm_server_ip> with the IP address you ──
# ── entered in URL when you added the APM integration (port 8200) ───────────
APM_SERVER_URL="http://<apm_server_ip>:8200"
if [[ "$APM_SERVER_URL" == *"<"* ]]; then
  echo "Edit setup.sh first: replace <apm_server_ip> in APM_SERVER_URL with your APM Server address." >&2
  exit 1
fi

# ── Database credentials (change before deploying to production) ──────────────
DB_NAME="inventory"
DB_USER="inventory_user"
DB_PASS="inventory_pass"
MYSQL_ROOT_PASS="rootpassword"       # <-- set a strong password before running

# =============================================================================
# 1. System packages
# =============================================================================
info "Updating package lists…"
apt-get update -qq

info "Installing MySQL, Python 3, pip, venv, Nginx…"
apt-get install -y -qq \
    mysql-server \
    python3 \
    python3-pip \
    python3-venv \
    nginx \
    curl

# =============================================================================
# 2. MySQL — set root password and seed database
# =============================================================================
info "Configuring MySQL root password…"
# Start MySQL if not already running
systemctl start mysql

# Set root password (safe to run more than once)
mysql -u root --connect-expired-password -e \
    "ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '${MYSQL_ROOT_PASS}'; FLUSH PRIVILEGES;" \
    2>/dev/null || warn "Could not set MySQL root password (may already be set)."

# =============================================================================
# 3. Python virtual environment and Flask dependencies
# =============================================================================
info "Creating Python virtual environment at $VENV_DIR…"
mkdir -p "$APP_DIR"
python3 -m venv "$VENV_DIR"

info "Installing Python dependencies…"
"$VENV_DIR/bin/pip" install --quiet --upgrade pip
"$VENV_DIR/bin/pip" install --quiet -r "$BACKEND_DIR/requirements.txt"

info "Installing OpenTelemetry instrumentation for the detected libraries (EDOT Python)…"
"$VENV_DIR/bin/edot-bootstrap" --action=install

info "Copying backend source to $APP_DIR…"
cp "$BACKEND_DIR/app.py" "$APP_DIR/app.py"

info "Seeding the inventory database…"
MYSQL_ROOT_PASS="$MYSQL_ROOT_PASS" \
DB_USER="$DB_USER" \
DB_PASS="$DB_PASS" \
DB_NAME="$DB_NAME" \
    "$VENV_DIR/bin/python" "$BACKEND_DIR/seed_db.py"

# =============================================================================
# 4. Frontend — copy to Nginx document root
# =============================================================================
info "Copying frontend files to $WEB_ROOT…"
mkdir -p "$WEB_ROOT"
cp -r "$FRONTEND_DIR/." "$WEB_ROOT/"
chown -R www-data:www-data "$WEB_ROOT"

# =============================================================================
# 5. Nginx site configuration
# =============================================================================
info "Installing Nginx site configuration…"
cp "$NGINX_CONF" "$NGINX_SITE"

# Update the root path in the config to match WEB_ROOT
sed -i "s|root  /var/www/inventory;|root  ${WEB_ROOT};|g" "$NGINX_SITE"

# Enable the site
ln -sf "$NGINX_SITE" /etc/nginx/sites-enabled/inventory

# Disable the default site if present
rm -f /etc/nginx/sites-enabled/default

info "Testing Nginx configuration…"
nginx -t

# =============================================================================
# 6. Systemd service for Flask API
# =============================================================================
info "Installing systemd service for the Flask API…"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Inventory Demo Flask API
After=network.target mysql.service

[Service]
Type=simple
User=www-data
WorkingDirectory=${APP_DIR}
Environment=DB_USER=${DB_USER}
Environment=DB_PASS=${DB_PASS}
Environment=DB_NAME=${DB_NAME}
Environment=OTEL_RESOURCE_ATTRIBUTES=service.name=sampleapp-backend,deployment.environment.name=development
Environment=OTEL_METRICS_EXPORTER=none
Environment=OTEL_TRACES_EXPORTER=otlp
Environment=OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
Environment=OTEL_EXPORTER_OTLP_ENDPOINT=${APM_SERVER_URL}
Environment=FLASK_DEBUG=0
#ExecStart=/opt/inventory-api/venv/bin/python /opt/inventory-api/app.py
ExecStart=/opt/inventory-api/venv/bin/opentelemetry-instrument /opt/inventory-api/venv/bin/python /opt/inventory-api/app.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable inventory-api

# =============================================================================
# 7. Start / restart services
# =============================================================================
info "Starting Flask API…"
systemctl restart inventory-api

info "Starting Nginx…"
systemctl restart nginx

# =============================================================================
# Summary
# =============================================================================
SERVER_IP=$(hostname -I | awk '{print $1}')
echo ""
echo -e "${GREEN}======================================================${NC}"
echo -e "${GREEN}  Setup complete!${NC}"
echo -e "${GREEN}======================================================${NC}"
echo ""
echo -e "  Frontend : http://${SERVER_IP}/"
echo -e "  API      : http://${SERVER_IP}/api/products"
echo ""
echo -e "  Flask service : sudo systemctl status inventory-api"
echo -e "  Nginx service : sudo systemctl status nginx"
echo -e "  API logs      : sudo journalctl -u inventory-api -f"
echo ""
