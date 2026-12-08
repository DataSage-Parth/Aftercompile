"""Read bounded source text without extracting ZIPs or executing code."""
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import os
import stat
import zipfile
from .outputs import REPORT_NAMES, SIGNATURE

MAX_FILE = 512 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_ENTRIES = 5000
SKIP = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', '.pytest_cache', 'audit-results', 'aftercompile-report', 'shipsafe-report'}
TEXT = {'.py', '.js', '.jsx', '.ts', '.tsx', '.vue', '.html', '.htm', '.css', '.scss', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.sql', '.rules', '.txt', '.md', '.lock', '.sh', '.env', '.xml', '.jinja', '.jinja2', '.j2', '.mjs', '.cjs', '.pem', '.key'}

@dataclass
class Snapshot:
    files: dict[str, str]
    names: set[str]
    skipped: int = 0
    sizes: dict[str, int] = field(default_factory=dict)


def safe_name(name):
    p = PurePosixPath(name)
    return bool(name and not p.is_absolute() and '\\' not in name and ':' not in name and '..' not in p.parts and all(ord(c) >= 32 and ord(c) != 127 for c in name))


def excluded(name):
    return bool(set(PurePosixPath(name).parts) & SKIP)


def is_text(name):
    p = PurePosixPath(name)
    return p.suffix.lower() in TEXT or p.name.lower() in {'dockerfile', 'makefile', 'procfile', 'license', 'pipfile', '.gitignore', '.env', '.env.example'} or p.name.startswith('.env.') or p.name.lower().startswith('dockerfile.')


def read_directory(target, add):
    for root, dirs, fs in os.walk(target, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not Path(root,d).is_symlink())
        report_bundle = SIGNATURE <= set(fs)
        for f in sorted(fs):
            if report_bundle and f in REPORT_NAMES:
                continue
            p = Path(root,f)
            name = p.relative_to(target).as_posix()
            if excluded(name) or p.is_symlink() or not p.is_file():
                continue
            def read(n, p=p):
                with p.open('rb') as stream:
                    return stream.read(n)
            add(name, p.stat().st_size, read)


def read_zip(target, add):
    if target.stat().st_size > 64*1024*1024:
        raise ValueError('ZIP exceeds 64 MiB')
    with zipfile.ZipFile(target) as z:
        entries = z.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError('ZIP entry limit exceeded')
        bundles = {}
        for info in entries:
            if not info.is_dir():
                p = PurePosixPath(info.filename)
                if p.name in REPORT_NAMES:
                    bundles.setdefault(p.parent, set()).add(p.name)
        for info in entries:
            if not safe_name(info.filename):
                raise ValueError('Unsafe ZIP path')
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError('ZIP contains symbolic link')
            if info.flag_bits & 1:
                raise ValueError('Encrypted ZIP entries are unsupported')
            if info.is_dir() or excluded(info.filename):
                continue
            p = PurePosixPath(info.filename)
            if p.name in REPORT_NAMES and SIGNATURE <= bundles.get(p.parent, set()):
                continue
            def read(n, info=info):
                with z.open(info) as stream:
                    return stream.read(n)
            add(info.filename, info.file_size, read)


def load(target):
    target = Path(target)
    files, names, sizes = {}, set(), {}
    total = count = skipped = 0
    def add(name, size, reader):
        nonlocal total, count, skipped
        count += 1
        if count > MAX_ENTRIES:
            raise ValueError('Source entry limit exceeded')
        if not safe_name(name):
            raise ValueError('Unsafe source path')
        if name in names:
            raise ValueError('Duplicate source path')
        names.add(name)
        sizes[name] = size
        if not is_text(name):
            return
        if size > MAX_FILE or total + size > MAX_TOTAL:
            skipped += 1
            return
        raw = reader(MAX_FILE + 1)
        if len(raw) > MAX_FILE or total + len(raw) > MAX_TOTAL or b'\x00' in raw:
            skipped += 1
            return
        total += len(raw)
        try:
            files[name] = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            skipped += 1
    if target.is_dir():
        read_directory(target, add)
    elif target.is_file() and zipfile.is_zipfile(target):
        read_zip(target, add)
        # GitHub archive convention: one common top-level directory.
        roots = {p.split('/')[0] for p in names}
        if len(roots) == 1 and names and all('/' in p for p in names):
            files = {p.split('/',1)[1]: v for p,v in files.items()}
            names = {p.split('/',1)[1] for p in names}
            sizes = {p.split('/',1)[1]: v for p,v in sizes.items()}
    else:
        raise ValueError('Provide a directory or valid ZIP file')
    return Snapshot(files, names, skipped, sizes)
