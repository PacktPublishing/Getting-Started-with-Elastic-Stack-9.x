# Chapter 13 — Instrumented Inventory Demo Application

This is the Chapter 9 inventory store (Nginx, a Flask REST API, and MySQL) with
the Chapter 13 instrumentation already applied:

- **Backend:** the Flask API runs under EDOT Python auto-instrumentation
  (`opentelemetry-instrument`) and sends traces to APM Server as
  `sampleapp-backend`.
- **Frontend:** `frontend/index.html` loads the Elastic RUM JavaScript agent and
  reports as `sampleapp-frontend`.

If you already deployed the Chapter 9 app and followed the steps in Chapter 13,
you don't need this folder. Use it to deploy the instrumented app from scratch,
or to compare with your own changes.

## Before you run it

You need the APM integration running on your Fleet Server, as set up in
Chapter 13. Then edit two values:

1. In `setup.sh`, replace `<apm_server_ip>` in `APM_SERVER_URL` with the IP
   address you entered in **URL** when you added the APM integration. The
   backend sends traces here. The script stops if you leave the placeholder in.
2. In `frontend/index.html`, replace `<apm_server_ip>` in `serverUrl` with the
   IP address of your APM Server that the reader's browser can reach. On cloud
   infrastructure, that's the public IP address.

Also set a strong `MYSQL_ROOT_PASS` in `setup.sh` before running it anywhere
other than a local lab.

## Run the setup script

The script uses `apt` and `systemd`, so run it on Ubuntu 22.04 or 24.04 (the
same machine described in Chapter 9). Copy this folder to the machine, then run:

```bash
cd ~/sample-app-instrumented
chmod +x setup.sh
sudo ./setup.sh
```

The script does everything the Chapter 9 script does, and also installs EDOT
Python (`elastic-opentelemetry` in `backend/requirements.txt`), runs
`edot-bootstrap --action=install` to add instrumentation for the libraries the
app uses, and starts the API under `opentelemetry-instrument` with the
`OTEL_*` settings from the chapter.

## Check that it works

```bash
sudo systemctl status inventory-api   # should show "active (running)"
sudo systemctl status nginx
```

Open the app in a browser and click around. In Kibana, **Observability** >
**Service inventory** should list `sampleapp-backend` and `sampleapp-frontend`
within a few minutes.

## Project structure

```
sample-app-instrumented/
├── setup.sh                 # One-shot install & configuration script (with EDOT Python)
├── README.md                # This file
├── backend/
│   ├── app.py               # Flask REST API
│   ├── seed_db.py           # Creates schema and inserts sample data
│   └── requirements.txt     # Python dependencies, including elastic-opentelemetry
├── frontend/
│   ├── index.html           # Single-page application shell with the RUM agent
│   ├── css/style.css
│   └── js/app.js
└── nginx/
    └── nginx.conf           # Nginx server block
```

For the API reference and troubleshooting, see the Chapter 9 `sample-app`
README.
