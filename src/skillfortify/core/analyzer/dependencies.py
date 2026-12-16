"""Supply-chain checks on a skill's declared dependencies.

``ParsedSkill.dependencies`` is filled by many parsers with different
vocabularies: package specifications from manifests, npm package names from
MCP server arguments, Python import names, required binaries. The checks here
only fire on forms that are unambiguous in any of those vocabularies, so an
import name or a binary name never matches:

- **Non-registry sources** -- a VCS URL, an archive URL, a PEP 508 direct
  reference, a local path, or an npm ``github:``/``file:``/``link:`` spec.
  These bypass the registry entirely, so nothing a lockfile or a registry
  audit records constrains what is installed; a ``git+`` URL without a commit
  also changes under the skill's feet.
- **Package index overrides** -- ``--index-url`` and ``--extra-index-url``
  in a requirements file. An extra index lets a package of the same name on
  another server win resolution, the dependency-confusion attack.

Unpinned versions and typosquatted names are deliberately not checked here:
both need a curated reference (pinning policy per ecosystem, a popular-name
list) to avoid flagging most benign skills.
"""

from __future__ import annotations

import re

#: Requirement-file options that redirect where packages are fetched from.
_INDEX_OPTIONS = ("--index-url", "-i ", "--extra-index-url", "--find-links", "-f ")

_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+", "git://", "git@")

_NPM_NON_REGISTRY = (
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "file:",
    "link:",
    "git+",
    "git://",
)

# PEP 508 direct reference: ``name @ url``.
_DIRECT_REFERENCE = re.compile(r"^[A-Za-z0-9][\w.\-\[\], ]*\s@\s*\S+")

# npm ``name@spec`` where spec is a non-registry source.
_NPM_SPEC = re.compile(r"^(@[^/\s]+/)?[^@\s]+@(?P<spec>.+)$")

_URL = re.compile(r"\b(?:https?|ftp)://", re.IGNORECASE)


def index_override(dependency: str) -> bool:
    """Return True if ``dependency`` is a requirements-file index option."""
    text = dependency.strip()
    return any(text.startswith(opt) for opt in _INDEX_OPTIONS) or text.startswith(
        ("--index-url=", "--extra-index-url=", "--find-links=")
    )


def non_registry_source(dependency: str) -> bool:
    """Return True if ``dependency`` installs from outside a package registry."""
    text = dependency.strip()
    if not text or index_override(text):
        return False

    # Editable installs and bare local paths.
    if text.startswith(("-e ", "--editable")):
        return True
    if text.startswith(("./", "../", "/", "~/", "file:")):
        return True

    lowered = text.lower()
    if lowered.startswith(_VCS_PREFIXES):
        return True
    if _URL.search(text) and not text.startswith("@"):
        # A URL anywhere in a specification line is an archive or VCS
        # download; registry specs never contain one.
        return True
    if _DIRECT_REFERENCE.match(text):
        return True

    npm = _NPM_SPEC.match(text)
    if npm:
        spec = npm.group("spec").strip().lower()
        if spec.startswith(_NPM_NON_REGISTRY) or _URL.search(spec):
            return True
    return False
