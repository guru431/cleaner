#!/usr/bin/env bash
# Установка и обновление Cleaner на сервере. Идемпотентен: повторный прогон обновляет код,
# зависимости и юнит, а главный ключ, базу, настройки, сертификат и правило ufw не трогает.
#
#   sudo bash install-cleaner.sh <каталог доставки> [логин первого администратора]
#
# Адрес, сети клиентов и шлюз — в профиле хоста deploy/hosts/<hostname -s>.conf (другое имя —
# sudo CLEANER_HOST=<имя> bash install-cleaner.sh …: переменная — после sudo, sudo сбрасывает окружение);
# профиля нет — установка не начинается.
#
# Каталог доставки — распакованный `git archive` с собранным ядром Rust в каталоге под root
# (`/root/stage-cleaner` с правами 0700 или `sudo mktemp -d`). git отдаёт файлы с LF по .gitattributes,
# поэтому CRLF, как установщикам vLLM, снимать не нужно. Логин нужен только при первой
# установке: тогда создаются база и главный ключ, а пароль администратора спрашивается
# с клавиатуры (ssh -t).
#
# Откат: если после выкатки самопроверка не прошла или служба не ответила по HTTPS,
# возвращаются прежние код, окружение, юнит, сценарии проверки и границ выхода наружу с их юнитами.
# Профиль host.env остаётся новым: он сверен с host в cleaner.toml и с сертификатом. Копия базы живёт только до ответа службы.
# Правило ufw ставится под отложенным откатом ufw-failsafe, который установщик взводит сам;
# снять страховку — после проверки НОВЫМ SSH-подключением.
set -euo pipefail

SRC=${1:?укажите каталог доставки}
ADMIN=${2:-}
APP=/opt/cleaner
DATA=/var/lib/cleaner
BACKUP_DIR=/var/backups/cleaner-rollback
ETC=/etc/cleaner
ENVF=$ETC/cleaner.env
CONF=$ETC/cleaner.toml
TLS=$ETC/tls
UNIT=/etc/systemd/system/cleaner.service
CHECK=/usr/local/sbin/check-cleaner.sh
EGRESS=/usr/local/sbin/cleaner-egress.sh
EGRESS_RULES=/usr/local/sbin/cleaner_egress_rules.py
EGRESS_UNIT=/etc/systemd/system/cleaner-egress.service
EGRESS_WATCH=/etc/systemd/system/cleaner-egress-watch
NFT_DROPIN=/etc/systemd/system/nftables.service.d/cleaner-egress.conf
HOST_ENV=$ETC/host.env
DRAIN_SOCKET=/run/cleaner/drain.sock
PORT=5464
readonly PORT
STAMP=$(date +%Y%m%d-%H%M%S)

log() { echo "[cleaner] $*"; }
fail() { echo "[cleaner] ОШИБКА: $*" >&2; exit 1; }

# --- Сторож каталога доставки: копия dashboard/deploy/stage-guard.sh из vLLM ---
# Каталог доставки обязан принадлежать root и не быть открытым на запись группе
# и остальным: иначе непривилегированный сосед подменит файл, который поставится от root.
require_safe_src() {
    local dir=$1 owner perms
    if [[ ! -d "$dir" ]]; then
        echo "[guard] нет каталога доставки: $dir" >&2
        exit 2
    fi
    owner=$(stat -c '%u' "$dir")
    perms=$(stat -c '%a' "$dir")
    if [[ "$owner" != "0" ]]; then
        echo "[guard] каталог доставки $dir принадлежит uid $owner, а не root." >&2
        echo "[guard] Доставляйте в каталог под root: mktemp -d или /root/stage-<шаг>." >&2
        exit 2
    fi
    if (( 0${perms} & 0022 )); then
        echo "[guard] каталог доставки $dir открыт на запись не только root ($perms)." >&2
        echo "[guard] Поправьте: chmod go-w $dir" >&2
        exit 2
    fi
}

[[ $(id -u) -eq 0 ]] || fail "нужны права root"
require_safe_src "$SRC"
[[ -d "$SRC/cleaner" && -f "$SRC/requirements-linux.txt" && -f "$SRC/native/Cargo.toml" ]] \
    || fail "$SRC — не дерево репозитория Cleaner"
command -v python3.12 >/dev/null || fail "нет python3.12"
export CLEANER_CORE=rust
python3.12 -IB -c 'import sys; sys.path.insert(0, sys.argv[1]); from cleaner.native import rust' "$SRC" \
    || fail "ядро Rust отсутствует, устарело или не подходит этому серверу"

# --- профиль хоста: HOST_IP, CLIENTS, INTERNAL, GATEWAY, CERT_NAME, SERVER_GUARD, GATEWAY_KEY_HINT ----
# Читается после проверки каталога доставки: он принадлежит root и закрыт на запись остальным.
HOST_NAME=${CLEANER_HOST:-$(hostname -s)}
[[ "$HOST_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "неверное имя профиля"
PROFILE="$SRC/deploy/hosts/$HOST_NAME.conf"
[[ -f "$PROFILE" ]] || fail "нет профиля хоста $PROFILE — заведите его в deploy/hosts/ или задайте CLEANER_HOST"
[[ ! -L "$PROFILE" && $(stat -c %u "$PROFILE") == 0 ]] && (( (8#$(stat -c %a "$PROFILE") & 022) == 0 )) \
    || fail "небезопасный профиль $PROFILE"
# shellcheck source=/dev/null
. "$PROFILE"
[[ -n "${HOST_IP:-}" && -n "${CLIENTS:-}" && -n "${INTERNAL:-}" && -n "${GATEWAY:-}" && -n "${CERT_NAME:-}" ]] \
    || fail "профиль $PROFILE неполон: нужны HOST_IP, CLIENTS, INTERNAL, GATEWAY, CERT_NAME"
if ! python3.12 - "$CLIENTS" "$INTERNAL" "${SERVER_GUARD:-0}" "$HOST_IP" <<'PY'
import ipaddress
import re
import sys
from pathlib import Path

try:
    ipaddress.IPv4Address(sys.argv[4])
    if sys.argv[3] not in ("0", "1"):
        raise ValueError("SERVER_GUARD должен быть 0 или 1")
    networks = []
    for field in sys.argv[1:3]:
        values = field.split()
        if not values or field != " ".join(values):
            raise ValueError("Укажите сети CLIENTS и INTERNAL через один пробел")
        parsed = [ipaddress.IPv4Network(value) for value in values]
        for value, network in zip(values, parsed, strict=True):
            if value not in (network.with_prefixlen, str(network.network_address)):
                raise ValueError(f"Нестандартная запись сети: {value}")
        if len(set(parsed)) != len(parsed):
            raise ValueError("Повтор сети в профиле")
        networks.append(parsed)
    clients, internal = networks
    coverage = tuple(ipaddress.collapse_addresses(internal))
    for client in [*clients, ipaddress.IPv4Network("127.0.0.0/8")]:
        if not any(client.subnet_of(network) for network in coverage):
            raise ValueError(f"CLIENTS: сеть {client} выходит за пределы INTERNAL")
    # check-cleaner.sh сравнивает те же списки после установки. Не применять заведомо неверный профиль.
    if sys.argv[3] == "1":
        guard = Path("/usr/local/sbin/ai-egress-guard.sh")
        entries = re.findall(r'^INTERNAL="(?:\$\{[A-Z_]+:-)?([^}"]*)\}?"$', guard.read_text(encoding="utf-8"), re.M)
        if len(entries) != 1 or sorted(entries[0].split()) != sorted(sys.argv[2].split()):
            raise ValueError(f"INTERNAL не совпадает с {guard}")
except (OSError, ValueError) as exc:
    sys.exit(str(exc))
PY
then
    fail "неверные сети в профиле $PROFILE"
fi
log "профиль хоста: $HOST_NAME ($HOST_IP, клиенты: $CLIENTS)"
exec 9>/run/cleaner-install.lock
flock -n 9 || fail "другая установка Cleaner уже выполняется"
# Первая установка или обновление — решается до любых изменений: откат обновления не должен
# останавливать работающую службу, если до замены файлов дело не дошло.
FIRST_INSTALL=1
[[ -d "$APP/cleaner" || -f "$UNIT" ]] && FIRST_INSTALL=0

# --- адрес и имя: настройки и сертификат создаются один раз и должны совпадать с профилем ---------
# Иначе проверка HTTPS по новому адресу получила бы «код 000» и откатила код, а новый host.env остался бы.
# Сверка — до любых изменений, host.env записывается после неё.
REISSUE_HINT="sudo ${CLEANER_HOST:+CLEANER_HOST=$HOST_NAME }CLEANER_REISSUE_CERT=1 bash $SRC/deploy/install-cleaner.sh $SRC (переменные — после sudo: sudo сбрасывает окружение)"
port_config=$CONF
[[ -f "$CONF" ]] || port_config="$SRC/deploy/cleaner.toml"
config_values=$(python3.12 - "$port_config" "$PORT" "$DATA" "$APP" <<'PY'
from pathlib import Path
import sys
import tomllib

with open(sys.argv[1], "rb") as config:
    settings = tomllib.load(config)
server = settings.get("server", {})
print(str(server.get("host", "127.0.0.1")))
print(int(server.get("port", sys.argv[2])))
data = (Path(sys.argv[4]) / settings.get("paths", {}).get("data_dir", "data")).resolve()
if not data.is_relative_to(Path(sys.argv[3]).resolve()):
    sys.exit("data_dir должен находиться внутри " + sys.argv[3])
db = data / "cleaner.db"
if db.is_symlink() or any(ord(char) < 32 for char in str(db)):
    sys.exit("неподдерживаемый путь к рабочей базе")
print(db)
PY
) || fail "не удалось прочитать [server] и [paths] в $port_config"
mapfile -t config_fields <<< "$config_values"
conf_host=${config_fields[0]}
conf_port=${config_fields[1]}
DB=${config_fields[2]}
[[ "$conf_port" == "$PORT" ]] || fail "в $port_config порт ${conf_port}, профиль Linux поддерживает только порт ${PORT}"
CHANGE_HOST=0
if [[ -f "$CONF" && "$conf_host" != "$HOST_IP" ]]; then
    [[ "${CLEANER_REISSUE_CERT:-0}" == 1 ]] || fail "адрес в $CONF не совпадает с профилем. Смена адреса: ${REISSUE_HINT}"
    CHANGE_HOST=1
fi
if [[ "${CLEANER_REISSUE_CERT:-0}" != "1" && -s "$TLS/cert.pem" ]]; then
    # || true: до ловушки сбой openssl под set -e завершил бы установщик молча, без сообщения ниже.
    san=$(openssl x509 -in "$TLS/cert.pem" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ') || true
    [[ ",${san}," == *",IPAddress:${HOST_IP},"* ]] \
        || fail "сертификат $TLS/cert.pem выпущен для ${san:-неизвестно}, а в профиле HOST_IP=${HOST_IP}. \
Выпустите его заново: ${REISSUE_HINT}"
    # Имя — только предупреждение: проверка HTTPS установщика идёт по адресу, а сертификат, выпущенный раньше
    # на другое имя, пришлось бы перевыпустить ради обновления — с новым отпечатком у всех клиентов шлюза.
    [[ ",${san}," == *",DNS:${CERT_NAME},"* ]] \
        || log "ВНИМАНИЕ: сертификат $TLS/cert.pem выпущен для ${san}, а в профиле CERT_NAME=${CERT_NAME}: \
по имени ${CERT_NAME} клиенты его не примут. Если имя нужно, выпустите сертификат заново: ${REISSUE_HINT}"
fi

# --- вспомогательные файлы: откат возвращает их вместе с кодом ----------------------
# Иначе после отката при прежнем коде остался бы новый сценарий таблицы, а сломанный новый сценарий
# не дал бы стартовать и прежней службе (ExecStartPre её юнита). Копия — до первой записи (после ловушки отката).
# host.env не возвращается: сверка выше гарантирует, что он совпадает с host в cleaner.toml, а прежний
# профиль разошёлся бы с адресом, который слушает служба, и check-cleaner.sh проверял бы не тот адрес.
AUX_FILES=("$CHECK" /usr/local/sbin/cleaner-check-ipv6.py "$EGRESS" "$EGRESS_RULES" "$EGRESS_UNIT"
           "$EGRESS_WATCH.service" "$EGRESS_WATCH.timer" "$NFT_DROPIN")
AUX_PREV=$(mktemp -d)
AUX_KEEP=0
trap 'if [[ $AUX_KEEP -eq 1 ]]; then log "Снимки для восстановления сохранены в $AUX_PREV"; else rm -rf "$AUX_PREV"; fi' EXIT
for f in "${AUX_FILES[@]}"; do
    if [[ -e "$f" ]]; then cp -a "$f" "$AUX_PREV/$(basename "$f")"; fi
done

# --- учётная запись и каталоги --------------------------------------------------
# Своя учётная запись, не aiservice: цепочка наблюдения сервера пишет исходящие
# попытки aiservice как происшествия. /opt/cleaner, а не /opt/ai: туда cleaner не войдёт.
id -u cleaner >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$DATA" --shell /usr/sbin/nologin cleaner
install -d -o root -g cleaner -m 0750 "$APP" "$ETC" "$TLS"
install -d -o cleaner -g cleaner -m 0700 "$DATA"
DB_DIR=${DB%/*}
if [[ ! -d "$DB_DIR" ]]; then
    install -d -o cleaner -g cleaner -m 0700 "$DB_DIR"
fi
if ! runuser -u cleaner -- test -w "$DB_DIR" || ! runuser -u cleaner -- test -x "$DB_DIR"; then
    fail "службе недоступен каталог базы $DB_DIR"
fi
install -d -o cleaner -g cleaner -m 0750 "$APP/models"     # модели слоя 4 и Docling: пишет только models download

# --- настройки: ставятся один раз, адрес службы — из профиля хоста -----------------
CONF_CREATED=0
if [[ ! -f "$CONF" ]]; then
    sed "s|^host = .*|host = \"${HOST_IP}\"   # профиль ${HOST_NAME}: только интерфейс сети клиентов (SEC-8)|" \
        "$SRC/deploy/cleaner.toml" > "$AUX_PREV/new.toml"
    grep -q "^host = \"${HOST_IP}\"" "$AUX_PREV/new.toml" || fail "в $CONF не подставился адрес $HOST_IP"
else
    log "настройки уже есть — не трогаю: $CONF"
fi

# --- сертификат: собственный, выпускается один раз -------------------------------
# Общий сертификат сервера (/etc/ai-services/tls/dashboard.*) не годится: его ключ
# может быть недоступен учётной записи службы и не содержать её адреса в SAN. Отпечаток в документы не
# выписывается — его печатают этот установщик и check-cleaner.sh.
# CLEANER_REISSUE_CERT=1 — выпустить заново (новый отпечаток: браузеры и агенты принимают его снова); прежний остаётся
# рядом. Нужен сертификатам до 28.10.2026: без keyCertSign их не принимает Claude Code (Bun) — шлюз агентов, план 5Б;
# и до 29.10.2026: с CA:TRUE (так openssl выпускает самоподписанный по умолчанию) их не принимает Codex (rustls) — план 5В.
TLS_SWAP=0
HOST_ENV_CHANGED=0
if [[ -e "$HOST_ENV" ]]; then cp -a "$HOST_ENV" "$AUX_PREV/host.env"; fi
if [[ "${CLEANER_REISSUE_CERT:-0}" == "1" || ! -s "$TLS/cert.pem" || ! -s "$TLS/key.pem" ]]; then
    # Каталог mktemp доступен только root. Рабочая пара остаётся на месте до остановки службы.
    NEXT="$AUX_PREV/new"
    mkdir -m 0700 "$NEXT"
    # Вывод openssl (точки генерации ключа) показывается, только если выпуск не удался.
    if ! out=$(
        umask 077
        openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
            -keyout "$NEXT/key.pem" -out "$NEXT/cert.pem" \
            -subj "/CN=${CERT_NAME} Cleaner" \
            -addext "subjectAltName=IP:${HOST_IP},DNS:${CERT_NAME}" \
            -addext "basicConstraints=critical,CA:FALSE" \
            -addext "keyUsage=digitalSignature,keyEncipherment,keyCertSign" \
            -addext "extendedKeyUsage=serverAuth" 2>&1
    ); then
        echo "$out" >&2
        fail "сертификат не выпущен — причина в выводе openssl выше"
    fi
    openssl x509 -in "$NEXT/cert.pem" -pubkey -noout > "$NEXT/cert.pub"
    openssl pkey -in "$NEXT/key.pem" -pubout > "$NEXT/key.pub"
    cmp -s "$NEXT/key.pub" "$NEXT/cert.pub" || fail "сертификат не соответствует ключу"
    openssl x509 -in "$NEXT/cert.pem" -noout -checkip "$HOST_IP" | grep -q 'does match' || fail "адрес сертификата неверен"
    chown root:cleaner "$NEXT/key.pem" "$NEXT/cert.pem"
    chmod 0640 "$NEXT/key.pem"
    chmod 0644 "$NEXT/cert.pem"
    for f in cert.pem key.pem; do
        if [[ -e "$TLS/$f" ]]; then
            cp -a "$TLS/$f" "$AUX_PREV/$f"
        fi
    done
    if [[ $CHANGE_HOST -eq 1 ]]; then
        cp -a "$CONF" "$AUX_PREV/cleaner.toml"
        sed "s|^host = .*|host = \"${HOST_IP}\"|" "$CONF" > "$NEXT/cleaner.toml"
        python3.12 -c 'import sys,tomllib; assert tomllib.load(open(sys.argv[1],"rb"))["server"]["host"] == sys.argv[2]' \
            "$NEXT/cleaner.toml" "$HOST_IP" || fail "не удалось подготовить смену адреса"
    fi
fi

# --- откат ----------------------------------------------------------------------
PREV_CODE=""
PREV_VENV=""
PREV_UNIT=""
# Каталог доставки закрыт для cleaner. Передаём ему код помощника, без пути к копии и без ключей.
DB_TOOL=$(<"$SRC/deploy/rollback_db.py")
DB_BACKUP=""
SCHEMA_BEFORE=""
STOPPED=0
INITIAL_STATE=""
START_ATTEMPTED=0
STARTUP_GATE="$ETC/.startup-check"
# Работающая служба останавливается до замены окружения и кода: её путь к пакету — $APP/cleaner, и после замены
# ленивые импорты брали бы новые модули вперемешку с уже загруженными старыми, до самого перезапуска.
# Останавливается в любом состоянии, кроме inactive и failed: служба, падающая по кругу (Restart=always), между
# попытками в activating (auto-restart), и отложенный запуск новой версии успел бы поднять схему базы до её копии.
stop_service() {
    local state drain_status
    state=$(systemctl is-active cleaner.service 2>/dev/null || true)
    if [[ -z "$INITIAL_STATE" ]]; then INITIAL_STATE=$state; fi
    if [[ $STOPPED -eq 0 && -z "$state" ]]; then
        rollback "не удалось определить состояние cleaner.service"
    fi
    if [[ $STOPPED -eq 0 && "$state" != "inactive" && "$state" != "failed" ]]; then
        if [[ "$state" == "active" || "$state" == "reloading" ]]; then
            STOPPED=1           # drain уже мог остановить службу к моменту сигнала
            if python3.12 "$SRC/deploy/drain_cleaner.py" "$DRAIN_SOCKET" "${CLEANER_DRAIN_TIMEOUT:-900}"; then
                log "служба остановлена после завершения операций"
            else
                drain_status=$?
                if [[ $drain_status -eq 3 ]]; then
                    rollback "служба не остановилась после завершения операций"
                fi
                STOPPED=0
                rollback "служба не подтвердила готовность к обновлению"
            fi
            return
        fi
        STOPPED=1
        # Ловушка ERR внутри функций без set -E не срабатывает: set -e вышел бы без отката.
        systemctl stop cleaner.service || rollback "служба не остановилась"
        log "служба остановлена до замены файлов"
    fi
}
schema_version() {  # номер схемы базы; читается от cleaner, чтобы файлы журнала WAL не стали чужими
    runuser -u cleaner -- python3.12 -c \
        'import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])' \
        "$DB"
}
login_status() {
    local code=""
    for _ in $(seq 1 30); do
        code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -m 3 --cacert "$TLS/cert.pem" \
            "https://${HOST_IP}:${PORT}/login" || true)
        [[ "$code" == "200" ]] && break
        sleep 2
    done
    printf '%s' "$code"
}
# Возвращает вспомогательные файлы из копии; файл, которого до прогона не было, снимается (юнит — с отключением).
# Код возврата 0 — были изменения, 1 — файлы не менялись, 2 — не удалось их восстановить.
restore_aux() {
    local f saved changed=1 failed=0
    for f in "${AUX_FILES[@]}"; do
        saved="$AUX_PREV/$(basename "$f")"
        if [[ -e "$saved" ]]; then
            if ! cmp -s "$saved" "$f"; then
                cp -a "$saved" "$f" || failed=1
                changed=0
            fi
        elif [[ -e "$f" ]]; then
            case "$f" in *.service|*.timer) systemctl disable --now "$(basename "$f")" >/dev/null 2>&1 || failed=1 ;; esac
            rm -f "$f" || failed=1
            changed=0
        fi
    done
    [[ $failed -eq 0 ]] || return 2
    return "$changed"
}
rollback() {
    trap '' HUP INT TERM
    trap - ERR
    set +e
    AUX_KEEP=1
    log "ОТКАТ: $1"
    local swapped=0 aux=0 failed=0
    if [[ ${START_ATTEMPTED:-0} -eq 1 ]]; then
        local state
        if ! systemctl stop cleaner.service ||
           ! state=$(systemctl show cleaner.service --property=ActiveState --value) ||
           [[ "$state" != "inactive" && "$state" != "failed" ]]; then
            log "откат прерван: остановка cleaner.service не подтверждена; рабочие файлы и копия $DB_BACKUP сохранены"
            exit "${2:-1}"
        fi
    fi
    if [[ ${START_ATTEMPTED:-0} -eq 1 ]]; then
        rm -f -- "$STARTUP_GATE" || failed=1
    fi
    if [[ -n "$PREV_CODE" && -d "$PREV_CODE" ]]; then
        if ! { rm -rf "$APP/cleaner" && mv -T -- "$PREV_CODE" "$APP/cleaner"; }; then
            failed=1
            log "не удалось вернуть прежний код из $PREV_CODE"
        fi
        swapped=1
    fi
    if [[ -n "$PREV_VENV" && -d "$PREV_VENV" ]]; then
        if ! { rm -rf "$APP/.venv" && mv "$PREV_VENV" "$APP/.venv"; }; then
            failed=1
            log "не удалось вернуть прежнее окружение из $PREV_VENV"
        fi
        swapped=1
    fi
    if [[ -n "$PREV_UNIT" && -f "$PREV_UNIT" ]]; then
        if ! cp -a "$PREV_UNIT" "$UNIT"; then
            failed=1
            log "не удалось вернуть прежний юнит из $PREV_UNIT"
        fi
        swapped=1
    fi
    if [[ ${TLS_SWAP:-0} -eq 1 ]]; then
        local f
        for f in cert.pem key.pem; do
            if [[ -f "$AUX_PREV/$f" ]]; then
                cp -a "$AUX_PREV/$f" "$TLS/$f" || failed=1
            else
                rm -f -- "$TLS/$f" || failed=1
            fi
        done
        if [[ -f "$AUX_PREV/cleaner.toml" ]]; then
            cp -a "$AUX_PREV/cleaner.toml" "$CONF" || failed=1
            HOST_IP=$conf_host
        fi
        log "завершён откат сертификата и профиля"
    fi
    if [[ ${TLS_SWAP:-0} -eq 1 || $FIRST_INSTALL -eq 1 ]]; then
        HOST_ENV_CHANGED=1
        if [[ -f "$AUX_PREV/host.env" ]]; then
            cp -a "$AUX_PREV/host.env" "$HOST_ENV" || failed=1
        else
            rm -f -- "$HOST_ENV" || failed=1
        fi
    fi
    if [[ ${CONF_CREATED:-0} -eq 1 ]]; then rm -f -- "$CONF" || failed=1; fi
    if restore_aux; then
        aux=1
        log "сценарии и юниты границ выхода наружу возвращены"
    elif [[ $? -eq 2 ]]; then
        failed=1
        log "не все вспомогательные файлы удалось восстановить"
    fi
    # Новая версия могла успеть поднять схему базы при старте: прежний код такую базу не откроет.
    if [[ ${START_ATTEMPTED:-0} -eq 1 && -n "$DB_BACKUP" && "$(schema_version 2>/dev/null || echo '?')" != "$SCHEMA_BEFORE" ]]; then
        # root открывает только собственную копию. С рабочим каталогом работает служебная учётная запись.
        if ! runuser -u cleaner -- python3.12 -I -c "$DB_TOOL" restore "$DB" < "$DB_BACKUP"; then
            failed=1
            log "не удалось вернуть базу из $DB_BACKUP"
        else
            log "база возвращена из копии $DB_BACKUP: новая версия успела изменить её схему"
        fi
    fi
    systemctl daemon-reload || failed=1
    if [[ ($aux -eq 1 || ${HOST_ENV_CHANGED:-0} -eq 1) && -e "$EGRESS_UNIT" ]]; then
        systemctl restart cleaner-egress.service || failed=1      # таблица — прежним сценарием, до запуска службы
        systemctl try-restart cleaner-egress-watch.timer || failed=1
    fi
    if [[ $FIRST_INSTALL -eq 1 ]]; then
        systemctl disable --now cleaner.service >/dev/null 2>&1 || failed=1
        # Код и юнит снимаются, чтобы следующий прогон снова был первой установкой: иначе он считался бы обновлением,
        # и его откат перезапускал бы службу, чей ExecStartPre ссылается на уже снятый сценарий таблицы.
        rm -rf "$APP/cleaner" || failed=1
        rm -f "$UNIT" || failed=1
        systemctl daemon-reload || failed=1
        log "первая установка не удалась; ключ и база сохранены"
    elif [[ $swapped -eq 1 || $STOPPED -eq 1 ]]; then
        if [[ $failed -ne 0 ]]; then
            log "откат неполный: прежняя служба оставлена остановленной"
        elif [[ ${INITIAL_STATE:-active} == inactive || ${INITIAL_STATE:-active} == failed || $STOPPED -eq 0 ]]; then
            log "до обновления служба не работала — оставлена остановленной"
        elif systemctl restart cleaner.service; then
            if [[ -n "$DB_BACKUP" && -f "$DB_BACKUP" && "$(login_status)" != "200" ]]; then
                failed=1
                log "прежняя служба не подтвердила запуск по HTTPS"
            else
                log "прежняя служба запущена"
            fi
        else
            failed=1
        fi
    else
        log "обновление не удалось до замены файлов: работающая служба не тронута"
    fi
    rm -rf "$APP/.venv.new" "$APP/cleaner.new" || failed=1
    if [[ -n "$DB_BACKUP" && -f "$DB_BACKUP" ]]; then
        if [[ $failed -eq 0 ]]; then
            shred -u -- "$DB_BACKUP" || rm -f -- "$DB_BACKUP" || failed=1
        fi
        if [[ $failed -ne 0 ]]; then
            log "копия базы для восстановления сохранена: $DB_BACKUP"
        fi
    fi
    journalctl -u cleaner.service -n 30 --no-pager || true
    AUX_KEEP=$failed
    exit "${2:-1}"
}
trap 'rollback "сбой в строке $LINENO"' ERR
trap 'rollback "получен SIGHUP" 129' HUP
trap 'rollback "получен SIGINT" 130' INT
trap 'rollback "получен SIGTERM" 143' TERM

# Код готовится целиком до остановки службы, без изменения рабочего каталога пакета.
rm -rf "$APP/cleaner.new"
# Время файлов сохраняется: git archive ставит им время коммита, и дата отпечатка кода (cleaner verify, подвал) — его.
cp -r --preserve=timestamps "$SRC/cleaner" "$APP/cleaner.new"
find "$APP/cleaner.new" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:cleaner "$APP/cleaner.new"
find "$APP/cleaner.new" -type d -exec chmod 0750 {} +
find "$APP/cleaner.new" -type f -exec chmod 0640 {} +

# --- окружение Python: пересобирается, только если изменился файл зависимостей ---
# Пакеты качает установщик от root, а не служба: её выход наружу ограничен портом 443 и записывается.
if ! cmp -s "$SRC/requirements-linux.txt" "$APP/.venv/requirements-linux.txt"; then
    rm -rf "$APP/.venv.new"
    (
        umask 022
        python3.12 -m venv "$APP/.venv.new"
        "$APP/.venv.new/bin/pip" install --no-input --quiet --require-hashes --only-binary=:all: \
            -r "$SRC/requirements-linux.txt"
        cp "$SRC/requirements-linux.txt" "$APP/.venv.new/requirements-linux.txt"
    )
    chown -hR root:cleaner "$APP/.venv.new"
    if [[ -d "$APP/.venv" ]]; then
        rm -rf "$APP/.venv.prev"
        stop_service
        PREV_VENV="$APP/.venv.prev"
        mv "$APP/.venv" "$PREV_VENV"
    fi
    mv "$APP/.venv.new" "$APP/.venv"
    # Окружение собрано под именем .venv.new, чтобы работающая служба до замены не лишилась пакетов,
    # которые она подгружает лениво. Пути в заголовках скриптов bin/ (pip и др.) и в activate
    # переписываются на настоящее имя; ссылки на интерпретатор grep -r не открывает.
    { grep -rlF "$APP/.venv.new" "$APP/.venv/bin" || true; } | xargs -r sed -i "s|$APP/\.venv\.new|$APP/.venv|g"
    log "окружение собрано по requirements-linux.txt"
else
    log "зависимости не менялись — окружение прежнее"
fi

# --- код: каталог заменяется целиком, прежний уезжает в копию --------------------
if [[ -d "$APP/cleaner" ]]; then
    stop_service
    PREV_CODE="$APP/cleaner.bak-$STAMP"
    mv -T -- "$APP/cleaner" "$PREV_CODE"
fi
mv "$APP/cleaner.new" "$APP/cleaner"

# --- юнит и проверка ---------------------------------------------------------------
if [[ -f "$AUX_PREV/new.toml" ]]; then
    CONF_CREATED=1
    install -o root -g cleaner -m 0640 "$AUX_PREV/new.toml" "$CONF"
    log "настройки установлены: $CONF"
fi
# Профиль — для cleaner-egress.sh и check-cleaner.sh, которые живут вне каталога доставки. Секретов в нём нет.
if [[ -d "$AUX_PREV/new" ]]; then
    if [[ $FIRST_INSTALL -eq 0 ]]; then stop_service; fi
    TLS_SWAP=1
    install -o root -g cleaner -m 0640 "$NEXT/key.pem" "$TLS/key.pem"
    install -o root -g cleaner -m 0644 "$NEXT/cert.pem" "$TLS/cert.pem"
    if [[ $CHANGE_HOST -eq 1 ]]; then
        install -o root -g cleaner -m 0640 "$NEXT/cleaner.toml" "$CONF"
    fi
fi
cmp -s "$PROFILE" "$HOST_ENV" || HOST_ENV_CHANGED=1
install -o root -g root -m 0644 "$PROFILE" "$HOST_ENV"
if [[ -f "$UNIT" ]] && ! cmp -s "$SRC/deploy/cleaner.service" "$UNIT"; then
    cp -a "$UNIT" "$AUX_PREV/cleaner.service"
    PREV_UNIT="$AUX_PREV/cleaner.service"
    cp -a "$PREV_UNIT" "$UNIT.bak-$STAMP"
    mapfile -t units < <(ls -1t "$UNIT".bak-* 2>/dev/null || true)
    for old in "${units[@]:3}"; do
        rm -f "$old"                   # хранятся три последние копии, как у кода
    done
fi
install -o root -g root -m 0644 "$SRC/deploy/cleaner.service" "$UNIT"
install -o root -g root -m 0755 "$SRC/deploy/check-cleaner.sh" "$CHECK"
install -o root -g root -m 0644 "$SRC/deploy/check_ipv6.py" /usr/local/sbin/cleaner-check-ipv6.py
# Границы выхода наружу (этап 3): цепочка ставится до перезапуска службы — без неё служба не стартует.
install -o root -g root -m 0755 "$SRC/deploy/cleaner-egress.sh" "$EGRESS"
install -o root -g root -m 0644 "$SRC/deploy/cleaner_egress_rules.py" "$EGRESS_RULES"
install -o root -g root -m 0644 "$SRC/deploy/cleaner-egress.service" "$EGRESS_UNIT"
# Таймер ставит таблицу заново, если её снял «flush ruleset» перезапуска nftables (раздел 15 спецификации).
install -o root -g root -m 0644 "$SRC/deploy/cleaner-egress-watch.service" "$EGRESS_WATCH.service"
install -o root -g root -m 0644 "$SRC/deploy/cleaner-egress-watch.timer" "$EGRESS_WATCH.timer"
install -D -o root -g root -m 0644 "$SRC/deploy/cleaner-egress.conf" "$NFT_DROPIN"
systemctl daemon-reload
systemctl enable cleaner-egress.service >/dev/null 2>&1
systemctl restart cleaner-egress.service
systemctl enable cleaner-egress-watch.timer >/dev/null 2>&1
systemctl restart cleaner-egress-watch.timer

# --- первая установка: база, главный ключ, первый администратор -------------------
if [[ ! -f "$ENVF" && ! -f "$DB" ]]; then
    [[ -n "$ADMIN" ]] || rollback "первая установка: укажите логин администратора вторым аргументом"
    ( cd "$APP" && CLEANER_CONFIG="$CONF" "$APP/.venv/bin/python" -m cleaner init --admin "$ADMIN" --env-file "$ENVF" )
    chown cleaner:cleaner "$DB"
    chmod 0600 "$DB"
elif [[ ! -f "$ENVF" || ! -f "$DB" ]]; then
    rollback "есть только одно из двух — $ENVF или $DB; верните второе (key import или копия базы)"
fi
if ! grep -q '^CLEANER_GATEWAY_KEY=..*' "$ENVF"; then
    log "Ключа шлюза нет: ${GATEWAY_KEY_HINT:-выпустите его в шлюзе сервера}; допишите строку CLEANER_GATEWAY_KEY=… в $ENVF через sudoedit и перезапустите службу: sudo systemctl restart cleaner.service"
fi

# --- копия базы: новая версия мигрирует схему при старте, а прежний код базу новой версии не откроет ----
if [[ $FIRST_INSTALL -eq 0 ]]; then
    SCHEMA_BEFORE=$(schema_version)
    install -d -o root -g root -m 0700 "$BACKUP_DIR"
    DB_BACKUP=$(mktemp "$BACKUP_DIR/cleaner.db.bak-$STAMP.XXXXXX")
    runuser -u cleaner -- python3.12 -I -c "$DB_TOOL" backup "$DB" > "$DB_BACKUP"
    log "копия базы до обновления: $DB_BACKUP (схема версии $SCHEMA_BEFORE); стирается, когда служба ответит"
fi

# --- самопроверка и запуск ------------------------------------------------------------
( cd "$APP" && runuser -u cleaner -- "$APP/.venv/bin/python" -m cleaner verify ) \
    || rollback "самопроверка на подложенных значениях не прошла"
START_ATTEMPTED=1
install -o root -g cleaner -m 0640 /dev/null "$STARTUP_GATE"
systemctl restart cleaner.service
code=$(login_status)
[[ "$code" == "200" ]] || rollback "служба не ответила по HTTPS (код ${code:-нет ответа})"
if [[ $FIRST_INSTALL -eq 1 ]]; then
    systemctl enable cleaner.service >/dev/null 2>&1
fi
# Сначала закрыть возможность отката, затем открыть приём запросов новой версии.
trap '' HUP INT TERM
rm -f -- "$STARTUP_GATE" || rollback "не удалось открыть приём запросов: $STARTUP_GATE"
trap - ERR
# Имя копии содержит время сохранения, mtime каталога принадлежит старому релизу.
mapfile -t backups < <(compgen -G "$APP/cleaner.bak-*" | LC_ALL=C sort -r)
for old in "${backups[@]:3}"; do
    rm -rf -- "$old"
done
# Копия базы нужна только откату этого прогона. В ней удалённые чаты вместе с ключами, обёрнутыми тем же главным
# ключом (FR-1.4, AC-1.10): она стирается, как и оставленные неполными откатами копии. shred — по возможности:
# журнал ФС и SSD его не гарантируют.
shopt -s nullglob
db_copies=("$BACKUP_DIR"/cleaner.db.bak-*)
if (( ${#db_copies[@]} )); then
    shred -u -- "${db_copies[@]}" || rm -f -- "${db_copies[@]}"
    log "копии базы стёрты: служба ответила, откат больше не нужен"
fi
# Копии старого установщика находятся в рабочем каталоге. root не открывает эти файлы.
( cd "$APP" && runuser -u cleaner -- find "$DB_DIR" -maxdepth 1 -type f -name 'cleaner.db.bak-*' -delete )
for f in cert.pem key.pem; do
    # До успешного запуска прежняя пара нужна только откату и лежит в закрытом каталоге.
    if [[ -f "$AUX_PREV/$f" ]]; then cp -a "$AUX_PREV/$f" "$TLS/$f.prev-$STAMP"; fi
    mapfile -t previous < <(compgen -G "$TLS/$f.prev-*" | LC_ALL=C sort -r)
    for old in "${previous[@]:3}"; do
        if [[ "$f" == key.pem ]]; then shred -u -- "$old"; else rm -f -- "$old"; fi
    done
done
trap - HUP INT TERM
log "служба отвечает: https://${HOST_IP}:${PORT}/login"

# --- вход: порт открыт только сети клиентов -------------------------------------------
# Имя страховки постоянное: ai-ctl boot-readiness и панель ищут ровно ufw-failsafe.timer.
# После правки ufw — рестарт ai-egress-guard, как у install-step8-perimeter.sh.
RULES="$(LC_ALL=C ufw status 2>/dev/null)" || fail "не удалось определить состояние ufw"
allowed=$(python3.12 "$EGRESS_RULES" --ufw "$PORT" <<< "$RULES")
missing=()
for net in $CLIENTS; do
    shown=${net%/32}                    # ufw пишет адрес узла без /32: иначе правило «не находилось» на каждом прогоне
    grep -Fxq "$shown" <<< "$allowed" || missing+=("$net")
done
if grep -qx 'Status: inactive' <<< "$RULES"; then
    log "ufw неактивен; правила ограничены таблицей cleaner_egress, страховка ufw не нужна"
elif [[ ${#missing[@]} -eq 0 ]]; then
    log "правила ufw для ${PORT} уже есть — страховку не взвожу"
else
    if systemctl is-active --quiet ufw-failsafe.timer ufw-failsafe.service; then
        fail "уже действует ufw-failsafe — проверьте предыдущие изменения, правила не тронуты"
    fi
    systemctl reset-failed ufw-failsafe.timer ufw-failsafe.service >/dev/null 2>&1 || true
    tag="cleaner-$STAMP-$$"
    systemd-run --on-active=10m --unit=ufw-failsafe /usr/bin/python3.12 "$EGRESS_RULES" \
        --rollback-ufw "$PORT" "$tag" "${missing[@]}" >/dev/null \
        || fail "страховка ufw-failsafe не поставлена — правила не тронуты"
    for net in "${missing[@]}"; do
        if ! ufw allow proto tcp from "$net" to any port "$PORT" comment "$tag" >/dev/null; then
            fail "правило ufw для ${PORT} из ${net} не добавлено, страховка вернёт прежний доступ"
        fi
    done
    systemctl try-restart ai-egress-guard.service >/dev/null 2>&1 || true
    log "правила ufw добавлены: ${PORT}/tcp из ${missing[*]}; страховка ufw-failsafe — 10 минут"
    log "ТЕПЕРЬ откройте НОВОЕ SSH-подключение и убедитесь, что оно проходит."
    log "После этого снимите страховку:  sudo systemctl stop ufw-failsafe.timer"
    log "Через 10 минут страховка удалит только добавленные сейчас правила Cleaner."
fi
# Правило для сети, которой больше нет в CLIENTS, установщик не снимает — его могли поставить и вручную, — а называет:
# check-cleaner.sh считает лишнее правило провалом. Сеть — поле после ALLOW (после ALLOW IN); ALLOW OUT и ALLOW FWD —
# не входящие к службе. Правила без протокола тоже открывают порт; ufw пишет адрес без /32, правила IPv6 — с «(v6)».
while read -r net; do
    for client in $CLIENTS; do
        [[ "${net%/32}" == "${client%/32}" ]] && continue 2
    done
    log "ВНИМАНИЕ: порт ${PORT} открыт и для ${net}, а в CLIENTS профиля её нет. Если это больше не клиент — \
под отдельной страховкой ufw-failsafe найдите номер правила (sudo ufw status numbered) и удалите его: sudo ufw delete <номер>"
done < <(printf '%s\n' "$allowed" | grep . || true)

log "отпечаток сертификата — сверить в браузере при первом входе:"
openssl x509 -in "$TLS/cert.pem" -noout -fingerprint -sha256
log "проверка фактом: sudo bash $CHECK"
