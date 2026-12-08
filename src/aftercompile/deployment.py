"""Conservative deployment configuration review without launching workloads."""
from pathlib import PurePosixPath

def scan_dockerfile(path, text, evaluated, add):
    user = None
    from_seen = False
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            continue
        instruction, value = parts[0].upper(), parts[1].strip()
        if instruction == "FROM":
            from_seen = True
            user = None
        elif instruction == "USER":
            user = (value.split()[0], line_number)
    if from_seen and user:
        evaluated.add("D17")
        if user[0].split(":", 1)[0] in {"root", "0"}:
            add("D17", path, user[1], "high", "Final Dockerfile stage explicitly selects the root user.", "Use a non-root runtime user when compatible with the workload; verify file permissions.")

def scan_public_files(snapshot, evaluated, add):
    for path in snapshot.names:
        p = PurePosixPath(path)
        if not ({"public", "static"} & set(p.parts[:-1])):
            continue
        base = p.name.lower()
        evaluated.add("S45")
        if base in {".env", "id_rsa", "id_ed25519"} or base.endswith((".pem", ".key", ".sqlite", ".sqlite3")):
            add("S45", path, 1, "high", "Sensitive-looking file is located in a conventional public or static asset directory; actual serving is not verified.", "Remove private assets from publicly served paths and check deployed access; rotate exposed secrets if necessary.")

def scan_deployment(snapshot, evaluated, add):
    scan_public_files(snapshot, evaluated, add)
    for path, text in snapshot.files.items():
        p = PurePosixPath(path)
        if {"tests", "examples"} & set(p.parts):
            continue
        if p.name.lower() == "dockerfile" or p.name.lower().startswith("dockerfile."):
            scan_dockerfile(path, text, evaluated, add)
