#!/usr/bin/env bash
# Интеграционный тест. Запускать только от root в новой одноразовой Ubuntu 24.04.
set -euo pipefail

[[ "${CLEANER_DEPLOY_TEST_VM:-}" == 1 && "$EUID" == 0 ]] || {
    echo "Требуется одноразовая Ubuntu-ВМ: sudo CLEANER_DEPLOY_TEST_VM=1 bash $0 <предыдущая ревизия>" >&2
    exit 2
}
[[ ! -e /etc/cleaner && ! -e /opt/cleaner && ! -e /var/lib/cleaner ]] || {
    echo "На ВМ уже есть установка Cleaner" >&2
    exit 2
}

ROOT=$(git rev-parse --show-toplevel)
PREVIOUS=$(git rev-parse --verify --end-of-options "${1:?укажите предыдущую ревизию}^{commit}")
mkdir -p "$ROOT/.tmp"
WORK=$(mktemp -d "$ROOT/.tmp/deploy-upgrade.XXXXXX")
trap 'rc=$?; if (( rc )); then journalctl -u cleaner.service -u cleaner-egress.service -u cleaner-egress-watch.service -n 60 --no-pager || true; fi; rm -rf -- "$WORK"' EXIT
export CARGO_HOME="$WORK/cargo" CARGO_TARGET_DIR="$WORK/target" TMPDIR="$WORK"
stage() {
    mkdir "$2"
    git -C "$ROOT" archive "$1" | tar -xf - -C "$2"
    sed -e 's/^CLIENTS=.*/CLIENTS="192.0.2.0\/24"/' \
        -e 's/^INTERNAL=.*/INTERNAL="127.0.0.0\/8 192.0.2.0\/24"/' \
        "$2/deploy/hosts/example.conf" > "$2/deploy/hosts/upgrade-test.conf"
}
stage "$PREVIOUS" "$WORK/old"
stage HEAD "$WORK/new"
stage HEAD "$WORK/fail"
if grep -q '^ExecStart=.*CLEANER_CORE=rust' "$WORK/old/deploy/cleaner.service"; then
    python3.12 "$WORK/old/native/build.py"
fi
python3.12 "$WORK/new/native/build.py"
sed -i 's|^CLIENTS=.*|CLIENTS="192.0.2.0/25"|' "$WORK/fail/deploy/hosts/upgrade-test.conf"
export CLEANER_HOST=upgrade-test
export NO_PROXY=127.0.0.1
CERT=/etc/cleaner/tls/cert.pem
DB=/var/lib/cleaner/cleaner.db
URL=https://127.0.0.1:5464

https() { curl --noproxy '*' --fail-with-body --silent --show-error --max-time 10 --cacert "$CERT" "$@"; }
schema() {
    runuser -u cleaner -- python3.12 -c \
        'import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])' "$DB"
}
installed() {
    systemctl is-active --quiet cleaner.service
    systemctl is-active --quiet cleaner-egress.service
    systemctl is-active --quiet cleaner-egress-watch.timer
    /usr/local/sbin/cleaner-egress.sh check
    https --retry 5 --retry-connrefused --retry-delay 1 "$URL/login" >/dev/null
    cmp "$1/deploy/cleaner.service" /etc/systemd/system/cleaner.service
    cmp "$1/deploy/cleaner-egress.service" /etc/systemd/system/cleaner-egress.service
    cmp "$1/deploy/cleaner-egress-watch.service" /etc/systemd/system/cleaner-egress-watch.service
    cmp "$1/deploy/cleaner-egress-watch.timer" /etc/systemd/system/cleaner-egress-watch.timer
}

# Одноразовая ВМ, в том числе при запуске через SSH на нестандартном порту.
connection=${SSH_CONNECTION:-}
ssh_port=${CLEANER_DEPLOY_SSH_PORT:-${connection##* }}
ssh_port=${ssh_port:-22}
[[ "$ssh_port" =~ ^[0-9]+$ && "$ssh_port" -ge 1 && "$ssh_port" -le 65535 ]]
systemd-run --on-active=10m --unit=ufw-failsafe /usr/sbin/ufw --force disable
ufw allow "$ssh_port/tcp"
ufw --force enable
LC_ALL=C ufw status | grep -Eq "^$ssh_port/tcp +ALLOW"
systemctl stop ufw-failsafe.timer
stock_reload=$(systemctl show nftables.service --property=ExecReload --value)
[[ "$stock_reload" == *'nft -f /etc/nftables.conf'* ]]
printf '%s\n' 'Invented-vm-password-456' 'Invented-vm-password-456' |
    setsid --wait bash "$WORK/old/deploy/install-cleaner.sh" "$WORK/old" test-admin
systemctl stop ufw-failsafe.timer
https "$URL/login" >/dev/null
old_schema=$(schema)
cert_digest=$(sha256sum "$CERT")
# Файл с главным ключом остаётся закрытым; вывод apikey содержит только ключ тестового пользователя.
key=$(
    set -a
    . /etc/cleaner/cleaner.env
    set +a
    export CLEANER_CONFIG=/etc/cleaner/cleaner.toml
    cd /opt/cleaner
    runuser -u cleaner --preserve-environment -- .venv/bin/python -m cleaner apikey add test-admin --name vm-test
)
chat=$(https -H "X-Cleaner-Key: $key" -H 'Content-Type: application/json' \
    -d '{"title":"Synthetic upgrade chat"}' "$URL/api/v1/chats" | python3.12 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
check_chat() {
    https -H "X-Cleaner-Key: $key" "$URL/api/v1/chats" |
        python3.12 -c 'import json, sys; assert any(row["id"] == sys.argv[1] for row in json.load(sys.stdin))' "$chat"
}

# Отсутствие ядра должно остановить обновление до остановки старой службы.
old_pid=$(systemctl show cleaner.service --property=MainPID --value)
if bash "$WORK/fail/deploy/install-cleaner.sh" "$WORK/fail" > "$WORK/no-core.log" 2>&1; then
    echo "Установка без ядра Rust ошибочно продолжилась" >&2
    exit 1
fi
grep -q 'ядро Rust отсутствует, устарело или не подходит' "$WORK/no-core.log"
[[ "$(systemctl show cleaner.service --property=MainPID --value)" == "$old_pid" ]]
check_chat
cp -a "$WORK/new/cleaner/_native" "$WORK/fail/cleaner/"

chmod 0700 "$WORK/new"
( cd "$WORK/new" && bash deploy/install-cleaner.sh "$WORK/new" )
installed "$WORK/new"
cmp "$WORK/new/cleaner/_native/_cleaner_core.abi3.so" /opt/cleaner/cleaner/_native/_cleaner_core.abi3.so
pid=$(systemctl show cleaner.service --property=MainPID --value)
grep -qF '/opt/cleaner/cleaner/_native/_cleaner_core.abi3.so' "/proc/$pid/maps"
check_chat
reload=$(systemctl show nftables.service --property=ExecReload --value)
[[ "$reload" == *'nft -f /etc/nftables.conf'*'/usr/local/sbin/cleaner-egress.sh'* ]]
[[ "$(systemctl show cleaner.service --property=MemoryDenyWriteExecute --value)" == yes ]]
[[ "$(systemctl show cleaner.service --property=SystemCallFilter --value)" != "" ]]
[[ "$(stat -c '%U:%G:%a' /var/backups/cleaner-rollback)" == root:root:700 ]]
if runuser -u cleaner -- test -x /var/backups/cleaner-rollback; then exit 1; fi
new_schema=$(schema)
[[ "$new_schema" -ge "$old_schema" && "$(sha256sum "$CERT")" == "$cert_digest" ]]
expected=$(find "$WORK/new/cleaner/storage/migrations" -name '*.sql' -printf '%f\n' | sort | tail -n 1)
[[ "$new_schema" -eq $((10#${expected%%_*})) ]]

# Дополнительное правило меняет таблицу без расширения доступа. Watch должен сверить всю таблицу.
nft add rule inet cleaner_egress input counter
if /usr/local/sbin/cleaner-egress.sh check; then exit 1; fi
systemctl start cleaner-egress-watch.service
/usr/local/sbin/cleaner-egress.sh check

# Прервать смену пары после каждой отдельной установки файла.
for target in key.pem cert.pem; do
    cp "$WORK/new/deploy/install-cleaner.sh" "$WORK/signal.sh"
    sed -i "/^    install .*NEXT.*$target.*TLS.*$target/a\    kill -TERM \$\$" "$WORK/signal.sh"
    if CLEANER_REISSUE_CERT=1 bash "$WORK/signal.sh" "$WORK/new" > "$WORK/signal.log" 2>&1; then
        exit 1
    fi
    grep -q 'получен SIGTERM' "$WORK/signal.log"
    [[ "$(sha256sum "$CERT")" == "$cert_digest" ]]
    if compgen -G "/etc/cleaner/tls/key.pem.prev-*" >/dev/null; then exit 1; fi
    installed "$WORK/new"
    check_chat
done

# Новая версия поднимает схему. Между готовностью и откатом запрос записи обязан получить 503.
# Прерывание установщика в этом интервале возвращает прежнюю схему.

printf 'CREATE TABLE upgrade_test_marker (id INTEGER);\n' > \
    "$WORK/fail/cleaner/storage/migrations/$(printf '%04d' "$((new_schema + 1))")_vm_test.sql"
python3.12 - "$WORK/fail/deploy/install-cleaner.sh" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
script = path.read_text()
needle = 'code=$(login_status)\n'
assert script.count(needle) == 1
script = script.replace(needle, needle + r'''
[[ "$code" == "200" ]] || rollback "проверка HTTPS не прошла"
write_code=$(curl --silent --show-error --max-time 10 --cacert "$TLS/cert.pem" -o /dev/null -w '%{http_code}' \
    -H "X-Cleaner-Key: $CLEANER_DEPLOY_TEST_KEY" -H 'Content-Type: application/json' \
    -d '{"title":"Synthetic request during upgrade"}' "https://$HOST_IP:$PORT/api/v1/chats")
[[ "$write_code" == "503" ]] || rollback "приём записи открыт до конца проверки (код $write_code)"
log "запись до конца проверки отклонена по HTTPS"
[[ "$(stat -c '%U:%G:%a' "$DB_BACKUP")" == root:root:600 ]] || rollback "права копии базы"
kill -HUP "$$"
''')
path.write_text(script)
PY
if CLEANER_REISSUE_CERT=1 CLEANER_DEPLOY_TEST_KEY="$key" bash "$WORK/fail/deploy/install-cleaner.sh" "$WORK/fail" > "$WORK/rollback.log" 2>&1; then
    echo "Ожидался откат после отказа проверки готовности" >&2
    exit 1
fi
cat "$WORK/rollback.log"
grep -q 'запись до конца проверки отклонена по HTTPS' "$WORK/rollback.log"
grep -q 'получен SIGHUP' "$WORK/rollback.log"
[[ ! -e /etc/cleaner/.startup-check ]]
if compgen -G "/var/backups/cleaner-rollback/cleaner.db.bak-*" >/dev/null; then exit 1; fi
grep -q 'новая версия успела изменить её схему' "$WORK/rollback.log"
installed "$WORK/new"
check_chat
[[ "$(schema)" -eq "$new_schema" && "$(sha256sum "$CERT")" == "$cert_digest" ]]
cmp "$WORK/new/deploy/hosts/upgrade-test.conf" /etc/cleaner/host.env
/usr/local/sbin/cleaner-egress.sh check
cmp "$WORK/new/cleaner/__main__.py" /opt/cleaner/cleaner/__main__.py
echo "Установка, обновление, восстановление правил и откат проверены."
