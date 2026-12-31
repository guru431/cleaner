"""SEC-1: сетевые библиотеки доступны только модулям выхода в сеть."""
import ast
import re
import socket
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "cleaner"
FORBIDDEN = ("httpx", "requests", "aiohttp", "socket", "urllib.request", "http.client")
ALLOWED_FILES = {PACKAGE / "local_llm.py"}
ALLOWED_DIR = PACKAGE / "egress"


def _source(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 12))
    import_types = (ast.Import, ast.ImportFrom)
    top_level = [node for node in tree.body if isinstance(node, import_types)]
    imports, calls = [], set()
    # Обходим поля напрямую без генератора для каждого узла. В списках встречаются и значения вне AST.
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, import_types):
            imports.append(node)
        elif isinstance(node, ast.Call):
            calls.add(getattr(node.func, "id", None) or getattr(node.func, "attr", None))
        for field in getattr(node, "_fields", ()):
            child = getattr(node, field)
            if isinstance(child, list):
                pending.extend(child)
            elif isinstance(child, ast.AST):
                pending.append(child)
    return path, top_level, imports, calls


@pytest.fixture(scope="module")
def sources():
    # Дерево предыдущего файла освобождается до разбора следующего.
    return [_source(path) for path in PACKAGE.rglob("*.py")]


def _imports(nodes: list[ast.AST]) -> Iterator[str]:
    for node in nodes:
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


def test_network_libraries_are_imported_only_by_egress_modules(sources):
    offenders = []
    for path, _, nodes, _ in sources:
        if path in ALLOWED_FILES or ALLOWED_DIR in path.parents:
            continue
        for name in _imports(nodes):
            if any(name == bad or name.startswith(bad + ".") for bad in FORBIDDEN):
                offenders.append(f"{path.relative_to(PACKAGE)}: {name}")
    assert offenders == []


def test_native_core_does_not_add_a_second_network_client():
    """Rust sockets would not go through the Python audit hook."""
    root = PACKAGE.parent / "native"
    packages = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    clients = {"reqwest", "hyper", "ureq", "curl", "isahc", "socket2", "rustls", "native-tls"}
    assert not clients.intersection(p["name"] for p in packages)
    sockets = re.compile(r"\b(?:TcpStream|TcpListener|UdpSocket|ToSocketAddrs|TcpSocket|to_socket_addrs)\b")
    assert not [p.name for p in (root / "src").rglob("*.rs") if sockets.search(p.read_text(encoding="utf-8"))]


def test_python_adapters_reference_registered_rust_exports():
    """A missing export used to surface only after starting a real chat or answer."""
    from cleaner.native import rust

    missing = []
    for path in PACKAGE.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if "from cleaner.native import rust" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Attribute):
                continue
            owner = node.value
            storage = isinstance(owner, ast.Attribute) and owner.attr == "storage"
            if storage:
                owner = owner.value
            if isinstance(owner, ast.Name) and owner.id == "rust" and not hasattr(rust.storage if storage else rust, node.attr):
                missing.append((path.relative_to(PACKAGE), node.lineno, node.attr))
    assert not missing


@pytest.mark.parametrize("constructor", ["OutgoingContext", "AgentOutgoing"])
def test_egress_input_is_built_only_by_the_pipeline(sources, constructor):
    """SEC-1: модуль выхода принимает только результат сборки ядра."""
    builders = {path.relative_to(PACKAGE).as_posix() for path, _, _, calls in sources if constructor in calls}
    assert builders == {"core/pipeline.py"}


def test_fast_suite_refuses_connections_beyond_loopback():
    """Сторож из conftest.py: внешний адрес и имя для DNS — отказ, петля — работает."""
    with pytest.raises(OSError, match="запрещено"):
        socket.create_connection(("192.0.2.10", 443), timeout=0.2)
    with pytest.raises(OSError, match="запрещено"):
        socket.getaddrinfo("huggingface.co", 443)
    with socket.create_server(("127.0.0.1", 0)) as server:
        with socket.create_connection(server.getsockname(), timeout=1):
            pass


HEAVY = ("torch", "transformers", "gliner", "docling", "huggingface_hub", "pymorphy3", "pypdfium2")


def test_heavy_libraries_are_imported_lazily(sources):
    """Модели и разбор документов грузятся по первому обращению: импорт пакета их не тянет (быстрый набор, запуск службы)."""
    offenders = []
    for path, top_level, _, _ in sources:
        for node in top_level:
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [f"{path.relative_to(PACKAGE)}: {n}" for n in names if n.split(".")[0] in HEAVY]
    assert offenders == []
