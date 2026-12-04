#!/usr/bin/env bash
# Границы выхода наружу службы Cleaner (SEC-15, раздел 15 спецификации). По умолчанию — только петля;
# рабочие сети задаёт профиль, который установщик кладёт в /etc/cleaner/host.env.
#
#   cleaner-egress.sh          — поставить таблицу nftables inet cleaner_egress (юнит cleaner-egress.service)
#   cleaner-egress.sh check    — код 0, если таблица совпадает с профилем (ExecStartPre=+ у cleaner.service)
#   cleaner-egress.sh watch    — check, а при провале — заново поставить таблицу (cleaner-egress-watch.timer)
#
# Пакеты учётной записи cleaner:
#   к внутренним сетям сервера              → пропустить
#   TCP 443 по IPv4, новое соединение       → записать «cleaner-out: » (не чаще 30 в минуту) и пропустить
#   остальное, в том числе весь IPv6 кроме петли → записать «cleaner-egress: » (не чаще 6 в минуту) и отклонить
# Запросы DNS идут локальному резолверу по петле.
#
# Своя таблица nftables, а не цепочка iptables рядом с ufw: ufw работает через iptables-nft в таблицах
# ip filter / ip6 filter и при reload и disable чистит их целиком, а чужую таблицу не видит. Цепочка
# iptables пропадала бы молча — и выход службы становился бы ШИРЕ, а не уже. Таблица заменяется одной
# транзакцией nft: пустой она не бывает ни мгновения. Отказ в своей таблице окончателен, что бы ни
# решили цепочки ufw, — пакет проходит, только если его пропустили все таблицы.
set -euo pipefail

USER_NAME=cleaner
TABLE=cleaner_egress
PORT=5464
readonly PORT
CLIENTS=127.0.0.0/8
# Внутренние сети и сети клиентов задаются вместе в локальном профиле хоста.
INTERNAL="127.0.0.0/8"
HOST_ENV=/etc/cleaner/host.env
# shellcheck source=/dev/null
if [[ -f "$HOST_ENV" ]]; then . "$HOST_ENV"; fi

check() {
    local installed
    installed=$(nft -sy list table inet "$TABLE" 2>/dev/null) \
        || { echo "cleaner-egress: нет таблицы $TABLE — выход наружу не ограничен" >&2; return 1; }
    if ! python3 "$(dirname "$0")/cleaner_egress_rules.py" "$(ruleset)" "$installed"; then
        echo "cleaner-egress: правила таблицы $TABLE не совпадают с профилем" >&2
        return 1
    fi
}

ruleset() {
    cat <<EOF
table inet $TABLE {
    # Только пакеты, у которых владелец сокета точно cleaner. У пакетов без сокета пользователя (туннели ядра,
    # WireGuard, ответы ядра) владельца нет: «skuid != …» на них не срабатывает, и они провалились бы в отказ —
    # так 15.10.2026 отклонялся UDP-туннель сервера. Положительный отбор их не трогает.
    chain output {
        type filter hook output priority filter; policy accept;
        meta skuid $uid jump cleaner
    }
    chain cleaner {
        ip daddr { $nets } return
        ip6 daddr ::1 return
        meta nfproto ipv4 tcp dport 443 ct state new limit rate 30/minute log prefix "cleaner-out: " level info
        meta nfproto ipv4 tcp dport 443 return
        limit rate 6/minute log prefix "cleaner-egress: " level warn
        meta l4proto tcp reject with tcp reset
        reject
    }
    # Входящие на порт службы — только из сетей клиентов и петли: второй слой за правилом ufw, как раньше
    # IPAddressDeny= юнита (он ограничивал оба направления и снят ради выхода на 443).
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport $PORT ip saddr != { $clients } drop
        tcp dport $PORT meta nfproto ipv6 ip6 saddr != ::1 drop
    }
}
EOF
}

uid=$(id -u "$USER_NAME") || { echo "нет пользователя $USER_NAME" >&2; exit 1; }
# Сверяем множества адресов. Убираем дубликаты петли и перекрывающиеся сети перед передачей nft.
networks=$(python3 - "$INTERNAL" "$CLIENTS 127.0.0.0/8" <<'PY'
import ipaddress
import sys

for group in sys.argv[1:]:
    print(",".join(str(net) for net in ipaddress.collapse_addresses(map(ipaddress.IPv4Network, group.split()))))
PY
)
nets=${networks%$'\n'*}
clients=${networks##*$'\n'}

if [[ "${1:-}" == "check" ]]; then
    check
    exit
fi

# Таймер восстанавливает и исчезнувшую, и частично изменённую таблицу.
if [[ "${1:-}" == "watch" ]]; then
    if check 2>/dev/null; then exit 0; fi
    echo "<4>cleaner-egress: таблица $TABLE пропала или неполна — ставлю заново" >&2
    systemctl restart cleaner-egress.service
    if check; then
        echo "<4>cleaner-egress: таблица $TABLE поставлена заново" >&2
        exit 0
    fi
    exit 1
fi

{ printf 'table inet %s\ndelete table inet %s\n' "$TABLE" "$TABLE"; ruleset; } | nft -f -
