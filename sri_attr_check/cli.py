import os
import sys
from pathlib import Path
from typing import Callable, List
from . import Asset, Result, analyze, error


def _posix_dir_open() -> bool:
    return all(hasattr(os, name) for name in ('O_NOFOLLOW', 'O_DIRECTORY', 'O_NONBLOCK'))


def _load_portable(root: Path, segments: List[str]) -> Asset:
    # Windows has no O_NOFOLLOW. Reject a symlink with lstat, then read the file.
    path = root
    try:
        if root.is_symlink():
            return 'symlink'
        for index, segment in enumerate(segments):
            path = path / segment
            if path.is_symlink():
                return 'symlink'
            if index < len(segments) - 1 and not path.is_dir():
                return 'missing' if not path.exists() else 'unreadable'
        if path.is_symlink():
            return 'symlink'
        if not path.is_file():
            return 'missing' if not path.exists() else 'unreadable'
        with open(path, 'rb') as file:
            return file.read(4194305)
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'symlink' if path.is_symlink() else 'unreadable'


def read_file(path: str, limit: int) -> Asset:
    try:
        with open(path, 'rb') as file:
            return file.read(limit + 1)
    except OSError:
        return 'unreadable'


def run(argv: List[str], read_bytes: Callable[[str, int], Asset] = read_file) -> Result:
    if argv in (['--help'], ['-h']):
        return 0, 'usage: sri-attr-check PAGE ASSET_DIR\n'
    if len(argv) != 2 or any(arg.startswith('-') for arg in argv):
        return error('usage')
    page = read_bytes(argv[0], 1048576)
    if not isinstance(page, bytes):
        return error('page-unreadable')
    if len(page) > 1048576:
        return error('too-large')
    try:
        html = page.decode('utf-8')
    except UnicodeDecodeError:
        return error('bad-encoding')
    root = Path(argv[1])
    if not root.is_dir() or root.is_symlink():
        return error('assets-not-dir')

    def load(segments: List[str]) -> Asset:
        if read_bytes is not read_file:
            path = root
            for segment in segments:
                path = path / segment
                if path.is_symlink():
                    return 'symlink'
            return read_bytes(str(path), 4194304)
        if not _posix_dir_open():
            return _load_portable(root, segments)
        descriptors = []
        path = root
        try:
            fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptors.append(fd)
            for index, segment in enumerate(segments):
                path = path / segment
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                if index < len(segments) - 1:
                    flags |= os.O_DIRECTORY
                fd = os.open(segment, flags, dir_fd=fd)
                descriptors.append(fd)
            if os.fstat(fd).st_mode & 0o170000 != 0o100000:
                return 'unreadable'
            with os.fdopen(os.dup(fd), 'rb') as file:
                return file.read(4194305)
        except FileNotFoundError:
            return 'missing'
        except OSError:
            return 'symlink' if path.is_symlink() else 'unreadable'
        finally:
            for fd in reversed(descriptors):
                os.close(fd)
    return analyze(html, load)


def main() -> int:
    code, output = run(sys.argv[1:], read_file)
    sys.stdout.write(output)
    return code
