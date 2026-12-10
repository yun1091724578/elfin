"""Shared helpers for eval-harness scripts."""

import os


def resolve_elfin_bin(repo_root: str) -> str:
    """Resolve the `elfin` CLI binary cross-platform without hardcoded host paths.

    Precedence:
    1. Explicit `ELFIN_BIN` environment variable.
    2. `CARGO_TARGET_DIR/debug/elfin(.exe)` (if set).
    3. `<repo>/target/debug/elfin(.exe)` (standard Cargo layout).
    4. Windows `cargo.cmd` ASCII cache (`%CORIN_CACHE_BASE%/elfin-target/debug/elfin.exe`,
       defaulting `CORIN_CACHE_BASE` to `E:\\corin-cache`).
    """
    explicit = os.environ.get("ELFIN_BIN")
    if explicit:
        return explicit

    exe = "elfin.exe" if os.name == "nt" else "elfin"
    candidates = []
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidates.append(os.path.join(cargo_target, "debug", exe))
        candidates.append(os.path.join(cargo_target, "release", exe))
    candidates.append(os.path.join(repo_root, "target", "debug", exe))
    candidates.append(os.path.join(repo_root, "target", "release", exe))
    if os.name == "nt":
        cache_base = os.environ.get("CORIN_CACHE_BASE", r"E:\corin-cache")
        candidates.append(os.path.join(cache_base, "elfin-target", "debug", exe))
        candidates.append(os.path.join(cache_base, "elfin-target", "release", exe))

    for path in candidates:
        if os.path.isfile(path):
            return path
    return candidates[0]
