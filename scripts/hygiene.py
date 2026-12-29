#!/usr/bin/env python3
"""Static security, proof-integrity, workflow-hardening, and secret hygiene checks.

Shared between local verification (`scripts/verify.sh`) and GitHub Actions CI.
Exits non-zero on any policy violation.
"""

import pathlib
import py_compile
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def check_rattle_sources(errors: list[str]) -> None:
    for root in ("sse/src", "cli/src"):
        for path in sorted((REPO_ROOT / root).rglob("*.rt")):
            rel = path.relative_to(REPO_ROOT)
            text = path.read_text(encoding="utf-8")
            for idx, line in enumerate(text.splitlines(), 1):
                code = line.split("//", 1)[0]
                for pat, label in (
                    (r"\bunsafe\b", "unsafe"),
                    (r"\bextern\b", "extern FFI"),
                    (r"\basm!\s*\(", "inline asm"),
                ):
                    if re.search(pat, code):
                        errors.append(f"{rel}:{idx}: forbidden {label}: {line.strip()}")

    for path in sorted((REPO_ROOT / "sse/src").rglob("*.rt")):
        rel = path.relative_to(REPO_ROOT)
        text = path.read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), 1):
            code = line.split("//", 1)[0]
            for pat, label in (
                (r"#\[unconfined\]", "#[unconfined] in core"),
                (r"#\[partial\]", "#[partial] in core"),
            ):
                if re.search(pat, code):
                    errors.append(f"{rel}:{idx}: forbidden {label}: {line.strip()}")

    lib_text = (REPO_ROOT / "sse/src/lib.rt").read_text(encoding="utf-8")
    if not re.search(r"^\s*#!\[total\]\s*$", lib_text, re.M):
        errors.append("sse/src/lib.rt: missing crate-level #![total]")


def check_bazel_and_antt(errors: list[str]) -> None:
    for rel in ("sse/BUILD.bazel", "cli/BUILD.bazel"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), 1):
            code = line.split("#", 1)[0]
            if re.search(r"(proved\s*=\s*False|unproved|axioms\s*=)", code):
                errors.append(f"{rel}:{idx}: weakened proof config: {line.strip()}")

    for root in ("sse/specs", "sse/proofs", "cli/proofs"):
        for path in sorted((REPO_ROOT / root).rglob("*.antt")):
            rel = path.relative_to(REPO_ROOT)
            for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("--", 1)[0]
                if re.search(r"(^|[^A-Za-z0-9_])\?[A-Za-z0-9_]*", code):
                    errors.append(f"{rel}:{idx}: unresolved AnTT hole: {line.strip()}")
                if re.search(r"^\s*axiom\b", code):
                    errors.append(f"{rel}:{idx}: forbidden AnTT axiom: {line.strip()}")


def check_container_and_scripts(errors: list[str]) -> None:
    docker_wrapper = (REPO_ROOT / "scripts/rattle-docker.sh").read_text(encoding="utf-8")
    if not re.search(r"@sha256:[0-9a-f]{64}", docker_wrapper):
        errors.append("scripts/rattle-docker.sh: container image must be pinned by immutable @sha256 digest")
    for flag in ("--cap-drop=ALL", "--security-opt=no-new-privileges"):
        if flag not in docker_wrapper:
            errors.append(f"scripts/rattle-docker.sh: missing hardening flag {flag}")

    for pattern in ("scripts/*.sh", "tests/*.sh"):
        for path in sorted(REPO_ROOT.glob(pattern)):
            rel = path.relative_to(REPO_ROOT)
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            if res.returncode != 0:
                errors.append(f"{rel}: bash syntax error: {res.stderr.strip()}")
            for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("#", 1)[0]
                if re.search(r"/tmp/[A-Za-z0-9._-]+", code):
                    errors.append(f"{rel}:{idx}: predictable /tmp path (use mktemp): {line.strip()}")

    for rel in ("scripts/hygiene.py", "tests/compare.py"):
        try:
            py_compile.compile(str(REPO_ROOT / rel), doraise=True)
        except py_compile.PyCompileError as exc:
            errors.append(f"{rel}: Python syntax error: {exc}")


def check_workflows(errors: list[str]) -> None:
    wf_dir = REPO_ROOT / ".github/workflows"
    if not wf_dir.is_dir():
        return
    for path in sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")):
        rel = path.relative_to(REPO_ROOT)
        text = path.read_text(encoding="utf-8")
        if not re.search(r"^permissions:\s*\{\s*\}\s*$", text, re.M):
            errors.append(f"{rel}: missing top-level least-privilege 'permissions: {{}}'")
        if "actions/checkout@" in text and "persist-credentials: false" not in text:
            errors.append(f"{rel}: actions/checkout must set 'persist-credentials: false'")
        for idx, line in enumerate(text.splitlines(), 1):
            m = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
            if m:
                ref = m.group(1)
                if not re.search(r"@[0-9a-f]{40}$", ref):
                    errors.append(f"{rel}:{idx}: action must be pinned to a 40-char commit SHA: {ref}")


def check_secrets_and_local_leaks(errors: list[str]) -> None:
    secret_patterns = [
        ("private_key", rb"BEGIN [A-Z ]*PRIVATE KEY"),
        ("github_token", rb"(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}"),
        ("aws_key", rb"AKIA[0-9A-Z]{16}"),
        ("google_key", rb"AIza[0-9A-Za-z_-]{20,}"),
        ("local_home_path", rb"(/home|/Users)/[A-Za-z0-9._-]+"),
    ]
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=REPO_ROOT).split(b"\0")
    for raw in files:
        if not raw:
            continue
        rel = raw.decode("utf-8")
        if rel == "scripts/hygiene.py":
            continue
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        for label, pat in secret_patterns:
            if re.search(pat, data):
                errors.append(f"{rel}: matched forbidden sensitive pattern '{label}'")


def main() -> int:
    errors: list[str] = []
    check_rattle_sources(errors)
    check_bazel_and_antt(errors)
    check_container_and_scripts(errors)
    check_workflows(errors)
    check_secrets_and_local_leaks(errors)

    if errors:
        for err in errors:
            print(f"HYGIENE ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: static security, proof, workflow, container, and secret hygiene checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
