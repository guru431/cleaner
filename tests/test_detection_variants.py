"""Synthetic regression set for logs, documents and credentials, evaluated without models."""
from cleaner.core.types import EntityType as T, Settings
from cleaner.eval import runner
from cleaner.eval.metrics import Example, GoldSpan


# The synthetic password includes an unescaped @ to test the userinfo boundary.
MONGODB_PASSWORD = "P@ssw0rd"

CASES = (
    (T.IP, "logs_10.1.2.5.tar.gz", "10.1.2.5"),
    (T.IP, "ping 10 . 1. 2 . 5", "10 . 1. 2 . 5"),
    (T.IP, "0x0a.0x01.0x02.0x05", "0x0a.0x01.0x02.0x05"),
    (T.IP, "IPv4: 167772165", "167772165"),
    (T.PASSPORT, "Паспорт 45-08-123456", "45-08-123456"),
    (T.KPP, "КПП 770-701-001", "770-701-001"),
    (T.INN, "ИНН 7707 083893", "7707 083893"),
    (T.OGRN, "ОГРНИП 304770000000019", "304770000000019"),
    (T.BANK_ACCOUNT, "IBAN gb82 west 1234 5698 7654 32", "gb82 west 1234 5698 7654 32"),
    (T.BANK_ACCOUNT, "БИК 044525225", "044525225"),
    (T.HOST, "printserver", "printserver"),
    (T.HOST, "cp-01", "cp-01"),
    (T.PERSON, "ФИО: Ivanov Ivan Ivanovich", "Ivanov Ivan Ivanovich"),
    (T.PERSON, "Signed by Ivan Petrov.", "Ivan Petrov"),
    (T.SECRET, "PSK 12345678", "12345678"),
    (T.SECRET, "WPA2: Secret!02", "Secret!02"),
    (T.SECRET, "jdbc:oracle:thin:demo/TmpP@ss7@//localhost:1521/db", "TmpP@ss7"),
    (T.SECRET, 'CONNECT TO sample USER demo USING "Test string!9"', "Test string!9"),
    (T.SECRET, "requirepass Alpha123!", "Alpha123!"),
    (T.SECRET, f"mongodb://app:{MONGODB_PASSWORD}@localhost:27017", MONGODB_PASSWORD),
    *((T.SECRET, f"{key} Qwerty123!", "Qwerty123!") for key in
      ("api_key", "API_KEY", "token", "ключ", "токен", "секрет", "psk", "WPA", "WPA2", "wep", "wifi")),
)


def test_log_and_config_variants_in_first_three_layers():
    examples = []
    for kind, text, value in CASES:
        start = text.index(value)
        examples.append(Example(text, (GoldSpan(start, start + len(value), kind, 1),)))
    examples += [Example(text, ()) for text in (
        "версия 10.1.2.5", "Заказ 167772165", "ключ реестра", "Token type Bearer",
        "WiFi подключён", "WPA2 поддерживается", "CONNECT TO demo USING INDEX",
    )]
    report = runner.run(examples, Settings(), ["1-3"], None)["1-3"]
    assert report.protected == report.entities, report.entities - report.protected
    assert report.typed == report.entities
    assert report.chars_outside == 0
