"""Build the Rust core alongside the Cleaner package."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def temp_environment(project: Path) -> dict[str, str]:
    """Keep Cargo and pytest temporary files off the Windows system drive when possible."""
    if sys.platform != "win32" or len(project.drive) != 2:
        return {}
    system = os.environ.get("SystemDrive", "").lower()
    if project.drive.lower() == system or Path(tempfile.gettempdir()).drive.lower() != system:
        return {}

    folder = project / ".tmp"
    folder.mkdir(exist_ok=True)
    return dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(folder))


def main():
    sys.path.insert(0, str(ROOT.parent))
    from cleaner._rust_source import BINARY, source_id

    stamp = source_id()
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    env = dict(os.environ, CLEANER_SOURCE_ID=stamp, PYO3_PYTHON=sys.executable)
    env.update(temp_environment(ROOT.parent))
    subprocess.run(["cargo", "build", "--release", "--lib", "--features", "python", "--locked", "--target-dir", str(target)],
                   cwd=ROOT, env=env, check=True)
    name = {"win32": "cleaner_core.dll", "darwin": "libcleaner_core.dylib"}.get(sys.platform, "libcleaner_core.so")
    BINARY.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BINARY.parent) as staging:
        staged = Path(staging) / BINARY.name
        shutil.copyfile(target / "release" / name, staged)
        subprocess.run([sys.executable, "-I", "-c",
                        "import sys; sys.path.insert(0, sys.argv[1]); import _cleaner_core as core; "
                        "sys.exit(core.SOURCE_ID != sys.argv[2])", staging, stamp], check=True, timeout=30)
        if source_id() != stamp:
            raise SystemExit("Rust sources changed during build")
        staged.replace(BINARY)
    print(f"{BINARY} ({stamp[:12]})")


if __name__ == "__main__":
    main()
