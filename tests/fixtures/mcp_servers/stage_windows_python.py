"""Stage CPython with its pure-Python stdlib for sandboxed Windows fixtures."""

import os
from pathlib import Path
import shutil
import sys
import sysconfig
import zipfile


def stage(destination: Path) -> None:
    destination.mkdir()
    base = Path(sys.base_prefix)
    executable = Path(sys._base_executable)
    shutil.copy2(executable, destination / "python.exe")
    for dll in base.glob("*.dll"):
        shutil.copy2(dll, destination / dll.name)

    # Put the standard library in one grantable file. Neither third-party
    # site-packages nor a sibling interpreter is part of scripted_stdio.py.
    lib = Path(sysconfig.get_path("stdlib"))
    archive = destination / "stdlib.zip"
    if (lib / "encodings").is_dir():
        with zipfile.ZipFile(archive, "w") as zipped:
            for directory, subdirs, files in os.walk(lib):
                subdirs[:] = [
                    name for name in subdirs
                    if name not in {"__pycache__", "site-packages", "test", "tests"}
                ]
                for name in files:
                    if name.endswith(".py"):
                        source = Path(directory) / name
                        zipped.write(source, source.relative_to(lib).as_posix())
    else:
        # The Windows embeddable distribution already ships a stdlib zip.
        existing = next(
            Path(p) for p in sys.path if p.endswith(".zip") and Path(p).is_file()
        )
        shutil.copy2(existing, archive)
    (destination / "python._pth").write_text("stdlib.zip\n.\n", encoding="ascii")


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
