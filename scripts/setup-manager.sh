#!/bin/bash
# =================================================================
#                     MADMIN Manager - Installer
# =================================================================
# Ubuntu 24.04 or 26.04. Installs the manager in /opt/madmin-manager:
#   - PostgreSQL database, venv, systemd unit (user madmin-manager, not root)
#   - PKI: agent CA, agent endpoint certificate, SSH CA, license key
#   - nginx: UI on --ui-port (443), agent endpoint with client
#     certificates on --agent-port (8443)
#   - the first administrator
#
# Usage:
#   sudo MADMIN_MANAGER_ADMIN_PASSWORD='...' bash setup-manager.sh --host manager.example.com [--ip 10.0.0.5]
#        [-u admin] [--ui-port 443] [--agent-port 8443] --ui-allow 10.0.0.0/24,192.0.2.10 | --ui-allow-any
#
# Update (rerun over an existing manager, after git pull): database,
# SECRET_KEY and PKI are kept, and so are the options given the first time:
#   sudo bash setup-manager.sh
# The administrator password is needed only when no user exists yet.
#
# --ui-allow: source addresses (CIDR, comma separated) allowed on the UI port;
# everything else gets 403 from nginx. Written to
# /etc/nginx/snippets/madmin-manager-ui-allow.conf: a reinstall without the
# option keeps the current list; to change it later, rerun with --ui-allow or
# edit the file and `nginx -t && systemctl reload nginx`. A first install
# needs it, or --ui-allow-any for a UI open to every address (test managers
# only, see docs/ROADMAP.md 10.4). The
# agent port stays open to the instances; support ports check their own IP.
#
# --host / --ip: the name and/or address instances use to reach the manager.
# They go into the agent endpoint certificate and into every enrollment token.
# A rerun without them reissues the certificate with the names it has now; a
# rerun with them must name all of those too (enrolled instances may use any
# of them), unless --replace-names says that dropping one is intended.
# Ports to open towards the manager: UI (operators), agent (instances), the
# support range 9100-9119 (operators; configurable in Settings).
# =================================================================
set -euo pipefail
# Fixed modes whatever the caller's umask (nginx reads the frontend)
umask 022

log_info() { echo -e "\033[34m[INFO]\033[0m $1"; }
log_success() { echo -e "\033[32m[SUCCESS]\033[0m $1"; }
log_error() { echo -e "\033[31m[ERROR]\033[0m $1" >&2; }
log_warning() { echo -e "\033[33m[WARNING]\033[0m $1"; }

ADMIN_USERNAME="admin"
ADMIN_PASSWORD="${MADMIN_MANAGER_ADMIN_PASSWORD:-}"
MANAGER_HOSTS=()
MANAGER_IPS=()
UI_PORT=443
AGENT_PORT=8443
UI_ALLOW=""
UI_ALLOW_ANY="false"
REPLACE_NAMES="false"

while [[ "$#" -gt 0 ]]; do
    case $1 in
        -u|--username) ADMIN_USERNAME="$2"; shift ;;
        -p|--password) log_error "-p is gone (the password showed in the process list): use MADMIN_MANAGER_ADMIN_PASSWORD=..."; exit 1 ;;
        --host) MANAGER_HOSTS+=("$2"); shift ;;
        --ip) MANAGER_IPS+=("$2"); shift ;;
        --ui-port) UI_PORT="$2"; shift ;;
        --agent-port) AGENT_PORT="$2"; shift ;;
        --ui-allow) UI_ALLOW="$2"; shift ;;
        --ui-allow-any) UI_ALLOW_ANY="true" ;;
        --replace-names) REPLACE_NAMES="true" ;;
        *) log_error "Unknown option: $1"; exit 1 ;;
    esac
    shift
done

if [[ $EUID -ne 0 ]]; then
    log_error "Run as root: sudo bash setup-manager.sh ..."
    exit 1
fi

INSTALL_DIR="/opt/madmin-manager"
DATA_DIR="$INSTALL_DIR/data"
SERVICE_USER="madmin-manager"
DB_NAME="madmin_manager"
DB_USER="madmin_manager"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
EXISTING="false"
[ -f "$INSTALL_DIR/backend/.env" ] && EXISTING="true"

# Names of the current endpoint certificate (an update): DNS SANs as --host,
# IP SANs as --ip, addresses in the canonical form of Python's ipaddress
canonical() {
    python3 -c 'import ipaddress, sys
try: print(ipaddress.ip_address(sys.argv[1]))
except ValueError: print(sys.argv[1])' "$1"
}
PREV_HOSTS=()
PREV_IPS=()
if [ "$EXISTING" = "true" ] && [ -f "$DATA_DIR/pki/server.pem" ]; then
    SANS="$(openssl x509 -in "$DATA_DIR/pki/server.pem" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n')"
    while read -r san; do
        case "$san" in
            DNS:*) PREV_HOSTS+=("${san#DNS:}") ;;
            "IP Address:"*) PREV_IPS+=("$(canonical "${san#IP Address:}")") ;;
        esac
    done <<< "$SANS"
fi

if [ ${#MANAGER_HOSTS[@]} -eq 0 ] && [ ${#MANAGER_IPS[@]} -eq 0 ]; then
    if [ ${#PREV_HOSTS[@]} -eq 0 ] && [ ${#PREV_IPS[@]} -eq 0 ]; then
        log_error "--host and/or --ip required (how instances reach the manager)"
        exit 1
    fi
    MANAGER_HOSTS=("${PREV_HOSTS[@]}")
    MANAGER_IPS=("${PREV_IPS[@]}")
    KEPT=("${MANAGER_HOSTS[@]}" "${MANAGER_IPS[@]}")
    log_info "Endpoint names kept from the current certificate: ${KEPT[*]}"
else
    GIVEN=" "
    for n in "${MANAGER_HOSTS[@]}" "${MANAGER_IPS[@]}"; do GIVEN+="$(canonical "$n") "; done
    MISSING=()
    for n in "${PREV_HOSTS[@]}" "${PREV_IPS[@]}"; do
        [[ "$GIVEN" == *" $n "* ]] || MISSING+=("$n")
    done
    if [ ${#MISSING[@]} -gt 0 ]; then
        if [ "$REPLACE_NAMES" != "true" ]; then
            log_error "The endpoint certificate now also names: ${MISSING[*]}. Instances enrolled with it would"
            log_error "stop connecting. Pass it again (--host/--ip), omit --host/--ip to keep the current names,"
            log_error "or add --replace-names if dropping it is intended."
            exit 1
        fi
        log_warning "Dropped from the endpoint certificate: ${MISSING[*]} (--replace-names)"
    fi
fi

# The password creates the first administrator: an update does not need it
if [ -n "$ADMIN_PASSWORD" ]; then
    # Same rules as the backend (validate_password_strength)
    if [ ${#ADMIN_PASSWORD} -lt 8 ] || ! [[ "$ADMIN_PASSWORD" =~ [A-Z] ]] || ! [[ "$ADMIN_PASSWORD" =~ [0-9] ]] \
            || ! [[ "$ADMIN_PASSWORD" =~ [^a-zA-Z0-9] ]]; then
        log_error "Password: at least 8 characters, one uppercase letter, one digit, one special character"
        exit 1
    fi
elif [ "$EXISTING" != "true" ]; then
    log_error "Administrator password required on a first install: MADMIN_MANAGER_ADMIN_PASSWORD=..."
    exit 1
fi

# A new manager states who may reach its UI: an open UI turns every
# account (and every unauthenticated endpoint) into an Internet target
if [ -z "$UI_ALLOW" ] && [ "$UI_ALLOW_ANY" != "true" ] && [ ! -f /etc/nginx/snippets/madmin-manager-ui-allow.conf ]; then
    log_error "--ui-allow <CIDR,...> required (or --ui-allow-any for a test manager open to every address)"
    exit 1
fi

PRIMARY_HOST="${MANAGER_HOSTS[0]:-${MANAGER_IPS[0]}}"

# --- Step 1: packages ---
log_info "Step 1/7: Installing packages..."
apt-get update
apt-get install -y postgresql postgresql-contrib libpq-dev python3-venv python3-dev python3-pip \
    build-essential libffi-dev nginx openssl curl

# --- Step 2: service user and database ---
log_info "Step 2/7: Service user and database..."
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
# Manager > Log reads the service journal
usermod -aG systemd-journal "$SERVICE_USER"

systemctl enable --now postgresql
if [ "$EXISTING" = "true" ]; then
    # Reinstall over an existing manager: keep the database and the keys
    DB_PASSWORD="$(sed -n 's#^DATABASE_URL=postgresql+asyncpg://[^:]*:\([^@]*\)@.*#\1#p' "$INSTALL_DIR/backend/.env")"
    SECRET_KEY="$(sed -n 's/^SECRET_KEY=//p' "$INSTALL_DIR/backend/.env")"
    log_warning "Existing installation found: database, SECRET_KEY and PKI are kept."
    if [ -z "$ADMIN_PASSWORD" ]; then
        # Checked before anything is deployed (an earlier run may have stopped before step 7)
        USERS="$(sudo -u postgres psql -d "$DB_NAME" -Atc 'SELECT count(*) FROM "user"' 2>/dev/null || echo 0)"
        if [ "${USERS:-0}" = "0" ]; then
            log_error "No user in the database yet: rerun with MADMIN_MANAGER_ADMIN_PASSWORD=... to create the administrator"
            exit 1
        fi
    fi
else
    DB_PASSWORD="$(openssl rand -hex 16)"
    SECRET_KEY="$(openssl rand -hex 32)"
    # On stdin, not in psql's arguments (visible in the process list)
    sudo -u postgres psql -q >/dev/null <<SQL
CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';
SQL
    sudo -u postgres psql -c "CREATE DATABASE $DB_NAME OWNER $DB_USER;" >/dev/null
fi

# --- Step 3: code and venv ---
log_info "Step 3/7: Deploying backend and frontend..."
mkdir -p "$INSTALL_DIR/backend" "$INSTALL_DIR/frontend" "$DATA_DIR"
cp -r "$PROJECT_DIR/backend/"* "$INSTALL_DIR/backend/"
cp -r "$PROJECT_DIR/frontend/"* "$INSTALL_DIR/frontend/"
if [ ! -x "$INSTALL_DIR/venv/bin/python3" ]; then
    python3 -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install -r "$INSTALL_DIR/backend/requirements.txt" \
    -c "$INSTALL_DIR/backend/requirements.lock"

cat > "$INSTALL_DIR/backend/.env" << EOF
DATABASE_URL=postgresql+asyncpg://$DB_USER:$DB_PASSWORD@localhost:5432/$DB_NAME
SECRET_KEY=$SECRET_KEY
DEBUG=false
DATA_DIR=$DATA_DIR
UI_PORT=$UI_PORT
AGENT_PORT=$AGENT_PORT
EOF
chown -R root:root "$INSTALL_DIR/backend" "$INSTALL_DIR/frontend"
chown root:"$SERVICE_USER" "$INSTALL_DIR/backend/.env"
chmod 640 "$INSTALL_DIR/backend/.env"
chown -R "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR"
chmod 700 "$DATA_DIR"
chmod -R a+rX "$INSTALL_DIR/frontend"

# --- Step 4: PKI ---
log_info "Step 4/7: PKI..."
PKI_ARGS=()
for h in "${MANAGER_HOSTS[@]}"; do PKI_ARGS+=(--host "$h"); done
for i in "${MANAGER_IPS[@]}"; do PKI_ARGS+=(--ip "$i"); done
cd "$INSTALL_DIR/backend"
if [ -f "$DATA_DIR/pki/ca.pem" ]; then
    # Same CA (the instances pin it): only the endpoint certificate is redone
    sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m manager.pki server-cert "${PKI_ARGS[@]}"
else
    sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m manager.pki init "${PKI_ARGS[@]}"
fi
# CAs nginx accepts client certificates from (written by init, rewritten here
# for installs older than the CA rotation)
sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m manager.pki trust-bundle
CA_FP="$(sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m manager.pki fingerprint)"
# UI certificate (DATA_DIR/ui-tls): links to the endpoint certificate unless
# one was installed from Settings, which a reinstall keeps
sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m manager.uicert ensure
cd - >/dev/null

# --- Step 5: nginx ---
log_info "Step 5/7: nginx..."
mkdir -p /etc/nginx/snippets
cat > /etc/nginx/snippets/madmin-manager-headers.conf << 'EOF'
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
EOF

# Who may reach the UI (enforced here, not by the application)
UI_ALLOW_FILE=/etc/nginx/snippets/madmin-manager-ui-allow.conf
if [ -n "$UI_ALLOW" ]; then
    {
        echo "# Source addresses allowed on the MADMIN Manager UI (setup-manager.sh --ui-allow)"
        IFS=',' read -ra CIDRS <<< "$UI_ALLOW"
        for c in "${CIDRS[@]}"; do
            c="$(echo "$c" | tr -d ' ')"
            [ -n "$c" ] || continue
            if ! python3 -c "import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)" "$c" 2>/dev/null; then
                log_error "--ui-allow: not an address or CIDR: $c"; exit 1
            fi
            echo "allow $c;"
        done
        echo "allow 127.0.0.1;"
        echo "deny all;"
    } > "$UI_ALLOW_FILE"
elif [ ! -f "$UI_ALLOW_FILE" ]; then
    echo "# Source addresses allowed on the MADMIN Manager UI: none set, open to all (setup-manager.sh --ui-allow)" > "$UI_ALLOW_FILE"
    log_warning "UI open to every source address (--ui-allow-any): use --ui-allow in production"
elif ! grep -q '^allow ' "$UI_ALLOW_FILE"; then
    log_warning "UI open to every source address ($UI_ALLOW_FILE): use --ui-allow in production"
fi

# Every proxied UI request: the agent certificate headers are blanked, so
# they can only ever come from the agent server below
cat > /etc/nginx/snippets/madmin-manager-proxy.conf << 'EOF'
proxy_pass http://127.0.0.1:8000;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-SSL-Client-Verify "";
proxy_set_header X-SSL-Client-Cert "";
proxy_set_header X-SSL-Group "";
EOF

cat > /etc/nginx/sites-available/madmin-manager.conf << EOF
limit_req_zone \$binary_remote_addr zone=manager_login:1m rate=10r/m;
limit_req_zone \$binary_remote_addr zone=manager_enroll:1m rate=10r/m;
# Pending registrations poll every 60 s each, possibly many behind one NAT address
limit_req_zone \$binary_remote_addr zone=manager_register_poll:1m rate=60r/m;
# Reports, per instance certificate (subject = CN instance id): every 10-600 s,
# a few more when a command finishes. 10m holds about 80000 instances
limit_req_zone \$ssl_client_s_dn zone=manager_report:10m rate=30r/m;
# The release repository (/repo/), per address: index checks and downloads
limit_req_zone \$binary_remote_addr zone=manager_repo:10m rate=60r/m;
limit_conn_zone \$binary_remote_addr zone=manager_repo_conn:10m;

map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}

# --- UI (operators) ---
server {
    listen $UI_PORT ssl;
    server_name _;
    # Its own certificate (Settings > Certificato della UI), never the agent
    # server's files directly: see backend/manager/uicert.py
    ssl_certificate $DATA_DIR/ui-tls/cert.pem;
    ssl_certificate_key $DATA_DIR/ui-tls/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    error_page 497 =301 https://\$host:\$server_port\$request_uri;
    client_max_body_size 4m;
    server_tokens off;
    include snippets/madmin-manager-headers.conf;
    include snippets/madmin-manager-ui-allow.conf;
    root $INSTALL_DIR/frontend;

    location /agent/ { return 404; }
    location /repo/ { return 404; }
    location = /api/auth/init { return 404; }

    location /static/vendor {
        alias $INSTALL_DIR/frontend/assets/vendor;
        expires 1y;
        add_header Cache-Control "public, immutable";
        include snippets/madmin-manager-headers.conf;
    }
    location /static {
        alias $INSTALL_DIR/frontend/assets;
        add_header Cache-Control "no-cache";
        include snippets/madmin-manager-headers.conf;
    }
    location /api/auth/token {
        limit_req zone=manager_login burst=10 nodelay;
        limit_req_status 429;
        include snippets/madmin-manager-proxy.conf;
    }
    # Backup downloads can be large
    location /api/backups {
        proxy_read_timeout 600s;
        proxy_buffering off;
        include snippets/madmin-manager-proxy.conf;
    }
    # Release upload (.release files, up to 1 GB, streamed to the backend)
    location = /api/releases {
        client_max_body_size 1g;
        proxy_request_buffering off;
        proxy_read_timeout 600s;
        include snippets/madmin-manager-proxy.conf;
    }
    location /api {
        proxy_read_timeout 120s;
        include snippets/madmin-manager-proxy.conf;
    }
    location /login { try_files /login.html =404; }
    location / { try_files \$uri \$uri/ /index.html; }
}

# --- Agent endpoint (instances, client certificates) ---
server {
    listen $AGENT_PORT ssl;
    server_name _;
    ssl_certificate $DATA_DIR/pki/server.pem;
    ssl_certificate_key $DATA_DIR/pki/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_client_certificate $DATA_DIR/pki/ca_trust.pem;
    ssl_verify_client optional;
    ssl_verify_depth 1;
    server_tokens off;
    client_max_body_size 2g;

    location = /agent/enroll {
        limit_req zone=manager_enroll burst=5 nodelay;
        limit_req_status 429;
        client_max_body_size 256k;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify "";
        proxy_set_header X-SSL-Client-Cert "";
    }
    # Token-less registration: no client certificate yet (the instance gets
    # one at approval). Without these the request fell into /agent/ below → 403
    location = /agent/register {
        limit_req zone=manager_enroll burst=5 nodelay;
        limit_req_status 429;
        client_max_body_size 256k;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify "";
        proxy_set_header X-SSL-Client-Cert "";
    }
    location ^~ /agent/register/ {
        limit_req zone=manager_register_poll burst=30 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify "";
        proxy_set_header X-SSL-Client-Cert "";
    }
    location = /agent/ca.pem {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify "";
        proxy_set_header X-SSL-Client-Cert "";
    }
    location = /agent/report {
        if (\$ssl_client_verify != SUCCESS) { return 403; }
        limit_req zone=manager_report burst=10 nodelay;
        limit_req_status 429;
        client_max_body_size 2m;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify \$ssl_client_verify;
        proxy_set_header X-SSL-Client-Cert \$ssl_client_escaped_cert;
        # Key exchange group of this connection (X25519MLKEM768 = hybrid
        # post-quantum): shown per instance and on the dashboard
        proxy_set_header X-SSL-Group \$ssl_curve;
        proxy_read_timeout 60s;
    }
    location /agent/ {
        if (\$ssl_client_verify != SUCCESS) { return 403; }
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify \$ssl_client_verify;
        proxy_set_header X-SSL-Client-Cert \$ssl_client_escaped_cert;
        # Support sessions and tunnels stay open; backups stream both ways
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
        proxy_request_buffering off;
    }
    # The release repository: instances that left keeping the security
    # updates (certificate of scope repo) and enrolled ones; anyone when
    # Settings > Aggiornamenti makes it public (the backend decides: a
    # request without a certificate is refused unless repo_access = public)
    location /repo/ {
        limit_req zone=manager_repo burst=30 nodelay;
        limit_req_status 429;
        limit_conn manager_repo_conn 4;
        limit_conn_status 429;
        client_max_body_size 16k;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header X-Real-IP \$remote_addr;
        # uvicorn trusts X-Forwarded-For from nginx (--proxy-headers): never the client's
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-SSL-Client-Verify \$ssl_client_verify;
        proxy_set_header X-SSL-Client-Cert \$ssl_client_escaped_cert;
        proxy_read_timeout 600s;
        proxy_buffering off;
    }
    location / { return 404; }
}
EOF
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/madmin-manager.conf /etc/nginx/sites-enabled/
nginx -t
systemctl enable nginx
systemctl restart nginx

# --- Step 6: systemd ---
log_info "Step 6/7: systemd service..."
cat > /etc/systemd/system/madmin-manager.service << EOF
[Unit]
Description=MADMIN Manager (FastAPI)
Wants=network-online.target postgresql.service
After=network-online.target postgresql.service

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=120
TimeoutStartSec=120
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR/backend
# One worker: agent states and sessions, support listeners, waiters and the login
# limiter live in this process. Never add --workers.
ExecStart=$INSTALL_DIR/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips=127.0.0.1 --ws-max-size 1048576
Restart=always
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF

# The service cannot reload nginx (unprivileged): it writes this file after a
# UI certificate change and root tests and reloads (backend/manager/uicert.py)
cat > /etc/systemd/system/madmin-manager-nginx-reload.path << EOF
[Unit]
Description=MADMIN Manager: nginx reload request (UI certificate)

[Path]
PathChanged=$DATA_DIR/ui-tls/reload

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/madmin-manager-nginx-reload.service << 'EOF'
[Unit]
Description=MADMIN Manager: test and reload nginx
# Never rate limited: a refused start would stop the path unit for good
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/sbin/nginx -t
ExecStart=/usr/bin/systemctl reload nginx
EOF
systemctl daemon-reload
systemctl enable madmin-manager-nginx-reload.path
systemctl restart madmin-manager-nginx-reload.path
systemctl enable madmin-manager.service
systemctl restart madmin-manager.service

log_info "Waiting for the backend..."
READY="false"
for _ in $(seq 1 60); do
    if curl -sf -o /dev/null http://127.0.0.1:8000/api/health; then READY="true"; break; fi
    sleep 2
done
if [ "$READY" != "true" ]; then
    log_error "MADMIN Manager did not start. Check: journalctl -u madmin-manager -e"
    exit 1
fi

# --- Step 7: administrator and agent URL ---
log_info "Step 7/7: Administrator and settings..."
if [ -z "$ADMIN_PASSWORD" ]; then
    log_info "Administrator: existing users kept"
else
    # The password reaches curl on stdin, never in a process's arguments
    INIT_HTTP=$(MM_INIT_USER="$ADMIN_USERNAME" MM_INIT_PASSWORD="$ADMIN_PASSWORD" python3 -c \
            "import json,os; print(json.dumps({'username': os.environ['MM_INIT_USER'], 'password': os.environ['MM_INIT_PASSWORD']}))" \
        | curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:8000/api/auth/init \
            -H "Content-Type: application/json" --data-binary @-)
    case "$INIT_HTTP" in
        201) log_success "Administrator created: $ADMIN_USERNAME" ;;
        409) log_warning "An administrator already exists: not created again" ;;
        *)   log_error "Administrator not created (HTTP $INIT_HTTP)"; exit 1 ;;
    esac
fi

AGENT_URL="https://$PRIMARY_HOST:$AGENT_PORT"
if (cd "$INSTALL_DIR/backend" && sudo -u "$SERVICE_USER" "$INSTALL_DIR/venv/bin/python" -m core.settings agent-url --if-empty "$AGENT_URL"); then
    :
else
    log_warning "Agent URL not set: set it in Settings ($AGENT_URL)"
fi
echo "First login: superusers must set up the 2FA (authenticator app) before using the UI."

echo ""
log_success "=========================================="
log_success "   MADMIN MANAGER INSTALLED"
log_success "=========================================="
echo "UI:              https://$PRIMARY_HOST$([ "$UI_PORT" = 443 ] || echo ":$UI_PORT")"
echo "Agent endpoint:  $AGENT_URL"
echo "CA fingerprint:  $CA_FP"
echo ""
echo "Open towards this host: tcp/$UI_PORT (operators), tcp/$AGENT_PORT (instances),"
echo "tcp/9100-9119 (operators: support sessions, range configurable in Settings)."
echo ""
echo "Enroll an instance: create a token in Enrollment, save it to a file on the"
echo "instance and run setup-madmin.sh ... --manager-token-file <file>."
echo "Logs: journalctl -u madmin-manager -f"
