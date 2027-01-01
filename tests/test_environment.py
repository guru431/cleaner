"""Проверки окружения этапа 1: библиотеки работают на установленном Python и без сети."""
import os
from pathlib import Path
import sys
import tempfile

import pytest
import regex
import tldextract


@pytest.mark.skipif(sys.platform != "win32", reason="размещение временных баз на Windows")
def test_windows_temp_off_system_drive(tmp_path, pytestconfig):
    system = os.environ["SystemDrive"].lower()
    project = pytestconfig.rootpath.drive.lower()
    if len(project) != 2 or project == system:
        pytest.skip("нужна рабочая копия на другом локальном диске")
    assert Path(tempfile.gettempdir()).drive.lower() != system
    if not os.environ.get("PYTEST_DEBUG_TEMPROOT") and not pytestconfig.getoption("basetemp"):
        assert tmp_path.drive.lower() != system


@pytest.mark.skipif(sys.platform != "win32", reason="временные файлы Cargo на Windows")
def test_windows_build_temp_respects_other_drives(tmp_path, monkeypatch):
    from native import build

    system = "C:" if tmp_path.drive.upper() != "C:" else "D:"
    monkeypatch.setenv("SystemDrive", system)
    monkeypatch.setattr(tempfile, "tempdir", system + "\\Temp")
    folder = tmp_path / ".tmp"
    assert build.temp_environment(tmp_path) == dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(folder))
    assert folder.is_dir()

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert build.temp_environment(tmp_path) == {}


def test_tldextract_works_offline_with_bundled_list():
    extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, extra_suffixes=("local",))
    public = extract("srv-dc01.msk.corp.contoso.ru")
    assert (public.subdomain, public.domain, public.suffix) == ("srv-dc01.msk.corp", "contoso", "ru")
    internal = extract("srv1.corp.local")
    assert (internal.subdomain, internal.domain, internal.suffix) == ("srv1", "corp", "local")
    assert extract("setup.unknownext").suffix == ""


def test_regex_module_interrupts_a_slow_pattern():
    with pytest.raises(TimeoutError):
        regex.search(r"^(a|aa)+$", "a" * 40 + "!", timeout=0.2)


def test_detect_secrets_scans_a_plain_string():
    from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
    from detect_secrets.core.scan import scan_line
    from detect_secrets.settings import transient_settings

    names = sorted(cls.__name__ for cls in get_mapping_from_secret_type_to_class().values())
    assert "AWSKeyDetector" in names
    with transient_settings({"plugins_used": [{"name": n} for n in names]}):
        found = [secret.secret_value for secret in scan_line('aws_access_key_id = AKIA' 'ZZZZZZZZZZZZZZZZ')]  # secret-scan:allow -- synthetic test fixture
    assert 'AKIA' 'ZZZZZZZZZZZZZZZZ' in found  # secret-scan:allow -- synthetic test fixture


def test_pymorphy3_knows_name_parts_offline():
    """Этап 2: словарь pymorphy3 ставится пакетом и работает без сети (раздел 5.9)."""
    import pymorphy3

    morph = pymorphy3.MorphAnalyzer()
    assert any("Surn" in p.tag and p.normal_form == "иванов" for p in morph.parse("Иванову"))
    assert any("Name" in p.tag and p.normal_form == "иван" for p in morph.parse("Ивана"))
    assert any("Patr" in p.tag for p in morph.parse("Петровича"))
