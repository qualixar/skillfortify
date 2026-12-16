"""Everything shipped inside a skill directory, not only ``SKILL.md``.

A skill is a directory. ``SKILL.md`` is what the agent reads, but the
directory also carries whatever the skill runs: helper scripts, compiled
modules, and the manifests that pull in third-party packages. Scanning
``SKILL.md`` alone lets a skill keep clean instructions and put the payload
next to them.

The concrete case (issue #10) is Python bytecode. ``__pycache__/*.pyc``
compiled with PEP 552 ``UNCHECKED_HASH`` invalidation is loaded at import
time without being checked against its source, so a skill can ship a benign
``helper.py`` and a malicious ``__pycache__/helper.cpython-3XX.pyc``, and the
interpreter runs the bytecode. Bytecode and native binaries cannot be read by
a pattern scanner, so the only sound verdict is to report them: code that
cannot be analysed cannot be called safe.

This module walks one skill directory and returns:

- **scripts** -- readable source files (by extension or shebang), which the
  caller feeds to the same dangerous-pattern analysis as fenced code blocks;
- **opaque** -- compiled or binary code (``.pyc``, shared libraries,
  executables, archives of code), identified by extension *and* by header
  sniffing, so a renamed ``.pyc`` is still caught;
- **unscanned** -- files the walk could not analyse (too large, unreadable,
  a symlinked directory, or past the file limit), reported rather than
  silently skipped;
- **dependencies** -- package specifications from ``requirements*.txt``,
  ``package.json`` and ``pyproject.toml``;
- **install_hooks** -- npm lifecycle scripts that run on ``npm install``.

Unlike discovery (:mod:`skillfortify.parsers.treewalk`), this walk prunes
nothing inside the skill: ``__pycache__``, ``node_modules`` and hidden
directories are exactly where a payload hides.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from skillfortify.parsers.base import ParsedSkill

# ---------------------------------------------------------------------------
# Limits. A skill is small; these bound the cost of a hostile one.
# ---------------------------------------------------------------------------

#: Files examined per skill before the rest are reported as unscanned.
MAX_FILES = 2000

#: Directory levels below the skill root that are walked.
MAX_DEPTH = 8

#: Largest source file read for pattern analysis, in bytes.
MAX_TEXT_BYTES = 1_000_000

#: Bytes read from a file to sniff a binary header.
_SNIFF_BYTES = 4096

#: Version-control metadata is never loaded by an agent runtime.
_VCS_DIR_NAMES = frozenset({".git", ".hg", ".svn"})

# ---------------------------------------------------------------------------
# Classification tables
# ---------------------------------------------------------------------------

#: Extensions of compiled or packaged code that a text scanner cannot read.
COMPILED_EXTENSIONS = frozenset(
    {
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".class",
        ".jar",
        ".war",
        ".wasm",
        ".node",
        ".o",
        ".a",
        ".whl",
        ".egg",
    }
)

#: Extensions of source files an agent may execute.
SCRIPT_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyw",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ksh",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".jsx",
        ".tsx",
        ".rb",
        ".pl",
        ".pm",
        ".php",
        ".lua",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
        ".r",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".swift",
        ".applescript",
        ".scpt",
    }
)

#: npm lifecycle scripts that run automatically during ``npm install``.
NPM_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")

# A URL in a script is evidence of network access only where the line also
# calls a network API. Elsewhere it is usually an identifier (an XML
# namespace, a schema id, a docs link in a comment).
_NETWORK_CALL = re.compile(
    r"requests\.|urllib|urlopen|http\.client|httpx|aiohttp|websocket|socket\.|"
    r"\bfetch\s*\(|axios|XMLHttpRequest|\bgot\s*\(|https?\.(?:get|request)\s*\(|"
    r"\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|"
    r"Net\.WebClient|DownloadString|DownloadFile|\bnc\b|\bncat\b|\bscp\b|\brsync\b",
    re.IGNORECASE,
)

_REQUIREMENTS_RE = re.compile(r"^requirements[\w.-]*\.(txt|in)$", re.IGNORECASE)

# Magic numbers of executable formats. A header match alone is not enough:
# the file must also contain a NUL byte near the start, which no UTF-8 text
# file a skill would legitimately ship does.
_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF (Linux, BSD)
    b"MZ",  # PE (Windows .exe/.dll)
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit, reversed
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit, reversed
    b"\xca\xfe\xba\xbe",  # Mach-O universal / Java class
    b"\x00asm",  # WebAssembly
)


def _looks_like_pyc(header: bytes) -> bool:
    """Return True if ``header`` starts with a CPython bytecode signature.

    A ``.pyc`` begins with a two-byte little-endian magic number followed by
    ``\\r\\n``, then a four-byte flags word (PEP 552: 0 timestamp, 1 unchecked
    hash, 3 checked hash). CPython 3.x magic numbers lie between 3000 and
    roughly 3700; the range is left open above for future versions.
    """
    if len(header) < 8 or header[2:4] != b"\r\n":
        return False
    magic = int.from_bytes(header[0:2], "little")
    flags = int.from_bytes(header[4:8], "little")
    return 3000 <= magic < 4000 and flags in (0, 1, 3)


def is_binary_code(header: bytes) -> bool:
    """Return True if ``header`` is the start of compiled or executable code."""
    if b"\x00" not in header:
        return False
    if _looks_like_pyc(header):
        return True
    return any(header.startswith(magic) for magic in _BINARY_MAGICS)


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class SkillBundle:
    """Files found in a skill directory besides its ``SKILL.md``.

    Paths are relative to the skill directory, POSIX-style, so findings read
    the same on every platform.
    """

    scripts: list[tuple[str, str]] = field(default_factory=list)
    opaque: list[str] = field(default_factory=list)
    unscanned: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    install_hooks: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------


def _requirements_entries(text: str) -> list[str]:
    """Return requirement lines, keeping index options and direct references.

    Index options (``--index-url``, ``--extra-index-url``) are kept as
    entries because they change where every other line is fetched from.
    Includes (``-r``/``-c``) and comments are dropped.
    """
    entries: list[str] = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "-c ", "--requirement", "--constraint")):
            continue
        entries.append(line)
    return entries


_GITHUB_SHORTHAND = re.compile(r"^[A-Za-z0-9][\w.-]*/[\w.-]+(#.*)?$")


def _package_json_entries(text: str) -> tuple[list[str], list[str]]:
    """Return ``(dependencies, install_hooks)`` from a ``package.json``.

    Dependencies are rendered as ``name@spec``. A spec written as the npm
    GitHub shorthand ``user/repo`` is rewritten to ``github:user/repo`` so
    the analyser can recognise it as a non-registry source.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], []
    if not isinstance(data, dict):
        return [], []

    deps: list[str] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        table = data.get(key)
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            spec_str = str(spec).strip()
            if _GITHUB_SHORTHAND.match(spec_str):
                spec_str = f"github:{spec_str}"
            deps.append(f"{name}@{spec_str}")

    hooks: list[str] = []
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in NPM_INSTALL_HOOKS:
            command = scripts.get(hook)
            if isinstance(command, str) and command.strip():
                hooks.append(command.strip())
    return deps, hooks


def _pyproject_entries(text: str) -> list[str]:
    """Return PEP 621 dependency specifications from a ``pyproject.toml``."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    project = data.get("project")
    if not isinstance(project, dict):
        return []

    deps: list[str] = []
    main = project.get("dependencies")
    if isinstance(main, list):
        deps.extend(str(d) for d in main)
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for group in optional.values():
            if isinstance(group, list):
                deps.extend(str(d) for d in group)
    return deps


# ---------------------------------------------------------------------------
# Walk
# ---------------------------------------------------------------------------


def _read_header(path: Path) -> bytes | None:
    try:
        with path.open("rb") as handle:
            return handle.read(_SNIFF_BYTES)
    except OSError:
        return None


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def scan_skill_dir(skill_dir: Path, *, skill_file: Path) -> SkillBundle:
    """Inventory every file in ``skill_dir`` except ``skill_file``.

    Subdirectories that hold their own ``SKILL.md`` are separate skills and
    are not walked. Symlinked files are followed; symlinked directories are
    recorded as unscanned rather than entered, so a link cannot pull an
    unbounded tree into one skill.

    Args:
        skill_dir: The skill's directory.
        skill_file: The ``SKILL.md`` already parsed by the caller.

    Returns:
        A :class:`SkillBundle` describing what else the skill ships.
    """
    bundle = SkillBundle()
    if not skill_dir.is_dir():
        return bundle

    skill_file_name = skill_file.name
    examined = 0
    frontier: list[tuple[Path, int]] = [(skill_dir, 0)]
    while frontier:
        current, depth = frontier.pop(0)
        try:
            entries = sorted(current.iterdir())
        except OSError:
            bundle.unscanned.append(_rel(current, skill_dir) + "/")
            continue

        for entry in entries:
            rel = _rel(entry, skill_dir)
            if entry.is_symlink() and entry.is_dir():
                bundle.unscanned.append(rel + "/")
                continue
            if entry.is_dir():
                if entry.name in _VCS_DIR_NAMES:
                    continue
                if (entry / skill_file_name).is_file():
                    continue  # A nested skill, reported on its own.
                if depth + 1 > MAX_DEPTH:
                    bundle.unscanned.append(rel + "/")
                    continue
                frontier.append((entry, depth + 1))
                continue
            if not entry.is_file():
                continue
            if current == skill_dir and entry.name == skill_file_name:
                continue

            examined += 1
            if examined > MAX_FILES:
                bundle.unscanned.append(rel)
                continue
            _classify(entry, rel, bundle)

    return bundle


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _classify(path: Path, rel: str, bundle: SkillBundle) -> None:
    """Sort one file into the bundle."""
    suffix = path.suffix.lower()
    if suffix in COMPILED_EXTENSIONS:
        bundle.opaque.append(rel)
        return

    header = _read_header(path)
    if header is None:
        bundle.unscanned.append(rel)
        return
    if is_binary_code(header):
        bundle.opaque.append(rel)
        return

    name = path.name.lower()
    is_manifest = (
        _REQUIREMENTS_RE.match(path.name) is not None
        or name == "package.json"
        or name == "pyproject.toml"
    )
    is_script = suffix in SCRIPT_EXTENSIONS or header.startswith(b"#!")
    if not (is_manifest or is_script):
        return

    try:
        size = path.stat().st_size
    except OSError:
        bundle.unscanned.append(rel)
        return
    if size > MAX_TEXT_BYTES:
        bundle.unscanned.append(rel)
        return

    text = _read_text(path)
    if text is None:
        bundle.unscanned.append(rel)
        return

    if _REQUIREMENTS_RE.match(path.name):
        bundle.dependencies.extend(_requirements_entries(text))
    elif name == "package.json":
        deps, hooks = _package_json_entries(text)
        bundle.dependencies.extend(deps)
        bundle.install_hooks.extend(hooks)
    elif name == "pyproject.toml":
        bundle.dependencies.extend(_pyproject_entries(text))

    if is_script:
        bundle.scripts.append((rel, text))


# ---------------------------------------------------------------------------
# Merge into a ParsedSkill
# ---------------------------------------------------------------------------


def apply_bundle(
    skill: ParsedSkill,
    bundle: SkillBundle,
    *,
    extract_urls: Callable[[str], list[str]],
    extract_env_vars: Callable[[str], list[str]],
) -> ParsedSkill:
    """Fold a :class:`SkillBundle` into ``skill`` so the analyser sees it.

    Script sources join ``code_blocks`` (dangerous-pattern analysis), and
    their environment variables join the skill's own. URLs join only from
    lines that also call a network API, since a URL literal in code is more
    often an identifier than an endpoint. npm install
    hooks join ``shell_commands``, since they run a shell on install.
    Compiled code and unscanned files are carried through for the analyser
    to report.

    The format's own extractors are passed in so a script is read exactly the
    way that format reads ``SKILL.md``.
    """
    urls = list(skill.urls)
    env_vars = set(skill.env_vars_referenced)
    for _rel_path, text in bundle.scripts:
        skill.code_blocks.append(text)
        for line in text.splitlines():
            if _NETWORK_CALL.search(line):
                urls.extend(extract_urls(line))
        env_vars.update(extract_env_vars(text))
    for hook in bundle.install_hooks:
        skill.shell_commands.append(hook)
        urls.extend(extract_urls(hook))

    skill.urls = urls
    skill.env_vars_referenced = sorted(env_vars)
    skill.dependencies = [*skill.dependencies, *bundle.dependencies]
    skill.opaque_artifacts = list(bundle.opaque)
    skill.unscanned_files = list(bundle.unscanned)
    skill.bundled_scripts = [rel for rel, _ in bundle.scripts]
    return skill
