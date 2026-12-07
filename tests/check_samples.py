import os
import sys
from pathlib import Path

root = Path('.')
for directory, dirs, files in os.walk(root, followlinks=False):
    for name in dirs + files:
        path = Path(directory) / name
        if path.is_symlink() or name == '__pycache__':
            raise SystemExit('invalid project entry: ' + str(path))
        if path.is_file():
            data = path.read_bytes()
            if b'\0' in data:
                raise SystemExit('NUL in project file: ' + str(path))
            try:
                data.decode('utf-8')
            except UnicodeDecodeError:
                raise SystemExit('non-UTF-8 project file: ' + str(path))
    dirs[:] = [d for d in dirs if d != '.git']

for page in sorted(Path('samples').glob('*.html')):
    expected = page.with_suffix('.out').read_bytes()
    expected_code = 1 if expected.endswith(b'verdict fail\n') else 0
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        os.dup2(write_fd, 1)
        os.close(write_fd)
        os.execvp('python3', ['python3', '-B', '-m', 'sri_attr_check', str(page), 'samples/assets'])
    os.close(write_fd)
    with os.fdopen(read_fd, 'rb') as stream:
        output = stream.read()
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != expected_code or output != expected:
        raise SystemExit('sample failed: ' + str(page))
