"""deploy/lock_linux.py: отказ от версий моложе MIN_AGE_DAYS (сеть подменена, время — подставное)."""
import io
import json
from datetime import datetime, timedelta, timezone

from deploy import lock_linux

NOW = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)


def test_versions_published_less_than_two_weeks_ago_are_refused():
    published = {
        ("truststore", "0.10.5"): NOW - timedelta(days=3),
        ("httpx2", "2.13.1"): NOW - timedelta(days=22),
        ("torch", "2.14.1"): NOW - timedelta(days=13, hours=23),
        ("local-only", "1.0"): None,
    }
    pins = {name: (version + ("+cpu" if name == "torch" else ""), []) for name, version in published}
    young = lock_linux.too_young(pins, sorted(pins), NOW, lambda name, version, _: published[(name, version)])
    assert young == ["local-only==1.0 (нет проверяемой даты колеса на PyPI)",
                     "torch==2.14.1 (01.10.2026)", "truststore==0.10.5 (12.10.2026)"]


def test_a_version_exactly_two_weeks_old_is_taken():
    pins = {"pytest": ("9.1.1", [])}
    assert lock_linux.too_young(pins, ["pytest"], NOW, lambda *_: NOW - timedelta(days=14)) == []


def test_a_fresh_ca_bundle_is_not_held_back():
    """certifi: свежая версия отзывает доверие к корням, и две недели ожидания держали бы их доверенными."""
    pins = {"certifi": ("2026.10.23", []), "truststore": ("0.10.5", [])}
    young = lock_linux.too_young(pins, ["certifi", "truststore"], NOW, lambda *_: NOW - timedelta(days=2))
    assert young == ["truststore==0.10.5 (13.10.2026)"]


def test_latest_matching_linux_wheel_controls_the_age(monkeypatch):
    def published(filename, digest, days):
        return {"filename": filename, "digests": {"sha256": digest},
                "upload_time_iso_8601": (NOW - timedelta(days=days)).isoformat()}

    payload = json.dumps({"urls": [
        published("sample-1.0.tar.gz", "old", 30),
        published("sample-1.0-cp312-cp312-manylinux_2_28_x86_64.whl", "linux", 7),
        published("sample-1.0-cp312-cp312-win_amd64.whl", "windows", 1),
        published("sample-1.0-py3-none-any.whl", "any", 25),
    ]}).encode()
    monkeypatch.setattr(lock_linux.urllib.request, "urlopen", lambda *args, **kwargs: io.BytesIO(payload))
    assert lock_linux.pypi_published("sample", "1.0", ["sha256:old", "sha256:linux", "sha256:windows", "sha256:any"]) == NOW - timedelta(days=7)
    assert lock_linux.pypi_published("sample", "1.0", ["sha256:old", "sha256:windows"]) is None


def test_project_cpu_wheels_use_release_dates_of_public_builds():
    from pathlib import Path
    pins = lock_linux.read_lock(Path(__file__).resolve().parents[1] / "requirements.txt")
    cpu = {name: pin for name, pin in pins.items() if pin[0].endswith("+cpu")}
    assert set(cpu) == {"torch", "torchvision"}

    def published(name, version, hashes):
        assert "+" not in version and hashes is None
        return NOW - timedelta(days=30)

    assert not lock_linux.too_young(cpu, sorted(cpu), NOW, published)
