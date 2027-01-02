import re
from pathlib import Path

# Patterns used to identify possible exposed secrets
PATTERNS = {
    "API Key": r"""(?i)api[_-]?key\s*[:=]\s*["'][^"'\s]{8,}["']""",
    "Password": r"""(?i)password\s*[:=]\s*["'][^"'\s]{8,}["']""",
    "Access Token": r"""(?i)access[_-]?token\s*[:=]\s*["'][^"'\s]{8,}["']""",
    "Secret Key": r"""(?i)secret[_-]?key\s*[:=]\s*["'][^"'\s]{8,}["']""",
    "Private Key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
}

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules"}

def scan_file(file_path):
    findings = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return findings

    for line_number, line in enumerate(content.splitlines(), start=1):
        for secret_type, pattern in PATTERNS.items():
            if re.search(pattern, line):
                findings.append((line_number, secret_type))

    return findings


def main():
    total = 0

    print("Starting Secret Detection Scan...\n")

    for file_path in ROOT.rglob("*"):
        if not file_path.is_file():
            continue

        if any(part in SKIP_DIRS for part in file_path.parts):
            continue

        if file_path == Path(__file__).resolve():
            continue

        findings = scan_file(file_path)

        for line_number, secret_type in findings:
            print(f"[WARNING] {secret_type} detected")
            print(f"File: {file_path.relative_to(ROOT)}")
            print(f"Line: {line_number}\n")
            total += 1

    if total:
        print(f"Scan completed: {total} possible secret(s) found.")
        raise SystemExit(1)

    print("Scan completed: No possible secrets detected.")


if __name__ == "__main__":
    main()