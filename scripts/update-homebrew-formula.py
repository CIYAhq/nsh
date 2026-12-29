#!/usr/bin/env python3
"""Render a deterministic, valid Homebrew Formula/nsh.rb from release SHA256SUMS.

Usage:
    python3 scripts/update-homebrew-formula.py \
        --version v1.0.0 \
        --sha256sums path/to/SHA256SUMS \
        --output Formula/nsh.rb
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Dict

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)$")

PLATFORMS = (
    ("macos-aarch64", "macos", "arm"),
    ("macos-x86_64", "macos", "intel"),
    ("linux-aarch64", "linux", "arm"),
    ("linux-x86_64", "linux", "intel"),
)

REQUIRED_ARTIFACTS = tuple(
    f"{binary}-{suffix}"
    for suffix, _, _ in PLATFORMS
    for binary in ("nsh", "nshd")
)


def normalize_version(raw: str) -> tuple[str, str]:
    """Return (bare_version, git_tag), e.g. ('1.0.0', 'v1.0.0')."""
    match = VERSION_RE.match(raw.strip())
    if not match:
        raise ValueError(
            f"invalid version '{raw}' (expected semantic version such as 'v1.0.0' or '1.0.0')"
        )
    bare = match.group(1)
    return bare, f"v{bare}"


def parse_sha256sums(path: Path) -> Dict[str, str]:
    """Parse a sha256sum / shasum -a 256 file into {artifact_name: sha256_hex}."""
    digests: Dict[str, str] = {}
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                raise ValueError(f"{path}:{line_no}: malformed SHA256SUMS line: {raw_line!r}")
            digest, raw_name = parts[0].lower(), parts[1].strip()
            if raw_name.startswith("*"):
                raw_name = raw_name[1:]
            name = os.path.basename(raw_name)
            if not HEX64_RE.match(digest):
                raise ValueError(
                    f"{path}:{line_no}: invalid SHA-256 hex digest '{digest}' for '{name}'"
                )
            if name in digests and digests[name] != digest:
                raise ValueError(f"{path}:{line_no}: conflicting SHA-256 entries for '{name}'")
            digests[name] = digest

    missing = [artifact for artifact in REQUIRED_ARTIFACTS if artifact not in digests]
    if missing:
        raise ValueError(
            f"{path}: missing required release artifacts in SHA256SUMS: {', '.join(missing)}"
        )
    return digests


def render_formula(version: str, tag: str, digests: Dict[str, str], repo: str = "CIYAhq/nsh") -> str:
    """Render a deterministic, Homebrew-idiomatic Formula/nsh.rb string."""
    base = f"https://github.com/{repo}/releases/download/{tag}"

    def platform_block(suffix: str, indent: str = "      ") -> str:
        nsh_sha = digests[f"nsh-{suffix}"]
        nshd_sha = digests[f"nshd-{suffix}"]
        return (
            f'{indent}url "{base}/nsh-{suffix}", using: :nounzip\n'
            f'{indent}sha256 "{nsh_sha}"\n'
            f"\n"
            f'{indent}resource "nshd" do\n'
            f'{indent}  url "{base}/nshd-{suffix}", using: :nounzip\n'
            f'{indent}  sha256 "{nshd_sha}"\n'
            f"{indent}end"
        )

    return (
        f'class Nsh < Formula\n'
        f'  desc "Post-quantum, carrier-agile drop-in successor to SSH"\n'
        f'  homepage "https://github.com/{repo}"\n'
        f'  version "{version}"\n'
        f'  license any_of: ["Apache-2.0", "MIT"]\n'
        f"\n"
        f"  on_macos do\n"
        f"    on_arm do\n"
        f'{platform_block("macos-aarch64")}\n'
        f"    end\n"
        f"\n"
        f"    on_intel do\n"
        f'{platform_block("macos-x86_64")}\n'
        f"    end\n"
        f"  end\n"
        f"\n"
        f"  on_linux do\n"
        f"    on_arm do\n"
        f'{platform_block("linux-aarch64")}\n'
        f"    end\n"
        f"\n"
        f"    on_intel do\n"
        f'{platform_block("linux-x86_64")}\n'
        f"    end\n"
        f"  end\n"
        f"\n"
        f"  def install\n"
        f'    os = OS.mac? ? "macos" : "linux"\n'
        f'    arch = Hardware::CPU.arm? ? "aarch64" : "x86_64"\n'
        f'    suffix = "#{{os}}-#{{arch}}"\n'
        f"\n"
        f'    bin.install "nsh-#{{suffix}}" => "nsh"\n'
        f'    resource("nshd").stage do\n'
        f'      bin.install "nshd-#{{suffix}}" => "nshd"\n'
        f"    end\n"
        f"\n"
        f'    generate_completions_from_executable(bin/"nsh", "completions")\n'
        f"  end\n"
        f"\n"
        f"  test do\n"
        f'    assert_match version.to_s, shell_output("#{{bin}}/nsh --version")\n'
        f'    assert_match version.to_s, shell_output("#{{bin}}/nshd --version")\n'
        f"  end\n"
        f"end\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate Formula/nsh.rb from a release version and SHA256SUMS file."
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Release version tag (e.g. v1.0.0 or 1.0.0).",
    )
    parser.add_argument(
        "--sha256sums",
        required=True,
        type=Path,
        help="Path to SHA256SUMS file containing digests for all platform binaries.",
    )
    parser.add_argument(
        "--output",
        default=Path("Formula/nsh.rb"),
        type=Path,
        help="Destination path for the generated Homebrew formula (default: Formula/nsh.rb).",
    )
    parser.add_argument(
        "--repo",
        default="CIYAhq/nsh",
        help="GitHub repository slug (default: CIYAhq/nsh).",
    )
    args = parser.parse_args(argv)

    try:
        bare_version, tag = normalize_version(args.version)
        digests = parse_sha256sums(args.sha256sums)
        formula = render_formula(bare_version, tag, digests, repo=args.repo)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(formula, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
