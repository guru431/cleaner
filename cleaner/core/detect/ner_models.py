"""Модели слоя 4 на процессоре (раздел 5.5): загружаются один раз при первом обращении и работают по одной.

Сеть не нужна: только локальные файлы (local_files_only), служба запущена с HF_HUB_OFFLINE=1.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path

from cleaner.core.detect.base import DetectorError
from cleaner.core.detect.ner import THRESHOLD, Found, NerLayer
from cleaner.models import GLINER_DIR, RUBERT_DIR
from cleaner.native import rust

log = logging.getLogger("cleaner.ner")

THREADS = 4             # процессор делится с эмбеддингами, распознаванием страниц и речи (NFR-3)
# Ветка B2 проверки начала этапа 2 (задача 3): обе константы — True. Только для rubert: динамическое квантование
# GLiNER ломает (замер 14.10: ноль находок), у него вместо этого — ONNX-файл quint8 из репозитория модели.
QUANTIZE = False
GLINER_ONNX = False
GLINER_ONNX_FILE = "onnx/model_quint8.onnx"
GLINER_LABELS = ("name", "organization", "location address")
_RUN = threading.Lock()  # модели выполняются по одной, чтобы не занимать все ядра


class RubertTagger:
    """redmadrobot-rnd/rubert-base-pii-ner: окно 512 токенов с шагом 128 (раздел 5.5, карточка модели)."""

    def __init__(self, path: Path):
        import torch
        from transformers import AutoModelForTokenClassification, AutoTokenizer, pipeline

        torch.set_num_threads(THREADS)
        model = AutoModelForTokenClassification.from_pretrained(path, local_files_only=True)
        if QUANTIZE:
            model = torch.ao.quantization.quantize_dynamic(model, {torch.nn.Linear}, dtype=torch.qint8)
        tokenizer = AutoTokenizer.from_pretrained(path, local_files_only=True)
        self._pipe = pipeline(
            "token-classification", model=model, tokenizer=tokenizer,
            aggregation_strategy="simple", stride=128, device="cpu",
        )

    def tag(self, text: str, *, progress=None) -> list[Found]:
        return rust.tag_rubert(self._pipe, text, _RUN, progress, Found)


class GlinerTagger:
    """knowledgator/gliner-pii-base-v1.0: перекрывающиеся окна по токенам её словного токенизатора."""

    def __init__(self, path: Path):
        import torch
        from gliner import GLiNER

        torch.set_num_threads(THREADS)
        if GLINER_ONNX:
            import onnxruntime

            options = onnxruntime.SessionOptions()
            options.intra_op_num_threads = THREADS          # по умолчанию ONNX Runtime занял бы все ядра
            options.inter_op_num_threads = 1
            self._model = GLiNER.from_pretrained(
                str(path), local_files_only=True, load_onnx_model=True, onnx_model_file=GLINER_ONNX_FILE,
                session_options=options,
            )
        else:
            self._model = GLiNER.from_pretrained(str(path), local_files_only=True)
            self._model.eval()

    def tag(self, text: str, *, progress=None) -> list[Found]:
        return rust.tag_gliner(self._model, text, _RUN, GLINER_LABELS, THRESHOLD, progress, Found)


# Оба адаптера загружаются при первом обращении и публикуются вместе.
NerModels = rust.NerModels
