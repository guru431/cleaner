"""Local model client authorization, stage isolation and manifest contracts."""
import json
from pathlib import Path

import pytest

from cleaner import models
from cleaner.core.detect.base import DetectorError
from cleaner.engines import Engines, LocalSettings
from cleaner.native import rust


def test_a_cached_client_does_not_keep_revoked_trust(repo, tmp_path):
    engine = Engines(repo, tmp_path, environ={"CLEANER_GATEWAY_KEY": "synthetic"})
    url = "https://gateway.example/v1"
    trusted = LocalSettings(url=url, trusted=frozenset({"gateway.example"}))
    assert engine.client(trusted) is engine.client(trusted)
    with pytest.raises(DetectorError, match="отклонён"):
        engine.client(LocalSettings(url=url))


def test_a_failed_or_untrusted_staging_directory_is_not_published(tmp_path):
    fetched = []

    def interrupted(path: Path):
        fetched.append(path)
        path.joinpath("partial").write_bytes(b"unfinished")
        raise RuntimeError("interrupted")

    def spec(name):
        return models.ModelSpec(name, "synthetic", lambda: "v1", interrupted)

    for name in ("..", "nested/model", "nested\\model"):
        with pytest.raises(ValueError, match="каталог модели"):
            models.install(tmp_path, spec(name))
    assert not fetched
    with pytest.raises(RuntimeError, match="interrupted"):
        models.install(tmp_path, spec("example"))
    assert len(fetched) == 1 and not list(tmp_path.iterdir())


def test_legacy_manifest_encoding_for_non_ascii_files(tmp_path):
    def fetch(path):
        path.joinpath("словарь-🌱.json").write_bytes(b"{}")

    spec = models.ModelSpec("пример", "тест", lambda: "v1", fetch)
    final = models.install(tmp_path, spec)
    manifest = (final / models.MANIFEST).read_text(encoding="utf-8")
    assert manifest == json.dumps(json.loads(manifest), indent=1, sort_keys=True)
    assert models.verify(tmp_path, spec) == []


def test_gliner_checks_weights_before_running_the_converter(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "gliner_config.json").write_bytes(b'{"encoder_config": {"name": "example"}}')
    (source / "tokenizer.json").write_bytes(b"{}")
    (source / "pytorch_model.bin").write_bytes(b"unverified")
    with pytest.raises(ValueError, match="контрольная сумма"):
        rust.model_gliner(source, tmp_path, lambda: pytest.fail("unverified weights reached the converter"))
