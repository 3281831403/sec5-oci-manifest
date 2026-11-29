"""Validation helpers for OCI image manifests.

A manifest document is either an image manifest (``config`` plus ``layers``) or
an image index (a list of child manifests).  Everything is computed from plain
mappings and strings, so the module has no third party dependencies.

Failure results always contain exactly ``{"ok": False, "reason": <code>}``:
policy material such as registry addresses or credentials is never echoed back.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

IMAGE_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)

_TOP_FIELDS = frozenset(
    {
        "schemaVersion",
        "mediaType",
        "config",
        "layers",
        "manifests",
        "annotations",
        "subject",
    }
)

_DESCRIPTOR_FIELDS = frozenset(
    {
        "mediaType",
        "digest",
        "size",
        "platform",
        "annotations",
        "urls",
        "artifactType",
    }
)

_ALLOWED_OS = ("linux", "windows")
_ALLOWED_ARCH = ("amd64", "arm64", "arm", "386")
_VARIANTS = {"arm64": ("v8",), "arm": ("v6", "v7")}
_FOREIGN_HINTS = ("foreign", "nondistributable")

_HEX_LENGTH = {"sha256": 64, "sha512": 128}

# Lowercase only: an upper case algorithm name or hex digit must not match.
_DIGEST_RE = re.compile(r"^(?P<algorithm>[a-z0-9]+):(?P<hex>[0-9a-f]+)$")


def _fail(reason: str) -> Dict[str, Any]:
    """Build a rejection result containing only the conclusion and reason code."""
    return {"ok": False, "reason": reason}


def _is_integer(value: Any) -> bool:
    """Booleans are ``int`` in Python but are not valid byte counts."""
    return isinstance(value, int) and not isinstance(value, bool)


def _digest_status(value: Any) -> str:
    """Return ``ok`` when the digest is well formed, else a reason code."""
    if not isinstance(value, str):
        return "digest-format"
    match = _DIGEST_RE.match(value)
    if match is None:
        return "digest-format"
    algorithm = match.group("algorithm")
    expected = _HEX_LENGTH.get(algorithm)
    if expected is None or len(match.group("hex")) != expected:
        return "digest-format"
    return "ok"


def _size_status(value: Any) -> str:
    """Structural size check: the size must exist and be a non-negative integer."""
    if not _is_integer(value) or value < 0:
        return "size-invalid"
    return "ok"


def _descriptor_status(entry: Any, *, require_size: bool) -> str:
    """Return ``ok`` when a descriptor has the expected shape."""
    if not isinstance(entry, Mapping):
        return "descriptor-invalid"
    if not _DESCRIPTOR_FIELDS.issuperset(entry.keys()):
        return "unknown-field"
    media_type = entry.get("mediaType")
    if not isinstance(media_type, str) or not media_type:
        return "media-type"
    digest = _digest_status(entry.get("digest"))
    if digest != "ok":
        return digest
    if require_size:
        size = _size_status(entry.get("size"))
        if size != "ok":
            return size
    return "ok"


def _policy_options(policy: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    return dict(policy or {})


def _allowed_algorithms(options: Mapping[str, Any]) -> Tuple[str, ...]:
    return tuple(options.get("allowed_algorithms") or ("sha256", "sha512"))


def parse_manifest(doc: Any) -> Dict[str, Any]:
    """Validate the shape of a manifest document and normalise its members."""
    if not isinstance(doc, Mapping):
        raise TypeError("manifest must be a mapping")
    if not _TOP_FIELDS.issuperset(doc.keys()):
        return _fail("unknown-field")
    if not _is_integer(doc.get("schemaVersion")) or doc.get("schemaVersion") != 2:
        return _fail("schema-version")
    media_type = doc.get("mediaType")
    if media_type in IMAGE_TYPES:
        kind = "image"
    elif media_type in INDEX_TYPES:
        kind = "index"
    else:
        return _fail("media-type")
    annotations = doc.get("annotations", {})
    if not isinstance(annotations, Mapping):
        return _fail("annotation-type")
    result: Dict[str, Any] = {
        "ok": True,
        "reason": "ok",
        "schema_version": 2,
        "media_type": media_type,
        "kind": kind,
        "config": None,
        "layers": [],
        "manifests": [],
        "annotations": dict(annotations),
    }
    if kind == "index":
        entries = doc.get("manifests")
        if not isinstance(entries, list) or not entries:
            return _fail("manifests-missing")
        children: List[Dict[str, Any]] = []
        seen_digests: set = set()
        for entry in entries:
            status = _descriptor_status(entry, require_size=True)
            if status != "ok":
                return _fail(status)
            if entry["mediaType"] in INDEX_TYPES:
                return _fail("nested-index")
            digest = entry["digest"]
            if digest in seen_digests:
                return _fail("digest-duplicate")
            seen_digests.add(digest)
            platform = entry.get("platform")
            if platform is not None:
                verdict = check_platform(platform)
                if not verdict["ok"]:
                    return _fail(verdict["reason"])
            children.append(dict(entry))
        result["manifests"] = children
        return result
    config = doc.get("config")
    if not isinstance(config, Mapping):
        return _fail("config-missing")
    status = _descriptor_status(config, require_size=False)
    if status != "ok":
        return _fail(status)
    layers = doc.get("layers")
    if not isinstance(layers, list) or not layers:
        return _fail("layers-missing")
    parsed_layers: List[Dict[str, Any]] = []
    seen_digests = set()
    for layer in layers:
        status = _descriptor_status(layer, require_size=True)
        if status != "ok":
            return _fail(status)
        digest = layer["digest"]
        if digest in seen_digests:
            return _fail("digest-duplicate")
        seen_digests.add(digest)
        parsed_layers.append(dict(layer))
    result["config"] = dict(config)
    result["layers"] = parsed_layers
    return result


def check_layers(
    layers: Sequence[Mapping[str, Any]], policy: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Check layer digests, sizes and distributability against the policy."""
    options = _policy_options(policy)
    allowed = _allowed_algorithms(options)
    max_size = options.get("max_layer_size")
    # Foreign / non-distributable layers are rejected unless explicitly allowed.
    allow_foreign = bool(options.get("allow_foreign", False))
    if not isinstance(layers, (list, tuple)) or not layers:
        return _fail("layers-missing")
    digests: List[str] = []
    seen_digests: set = set()
    total = 0
    for layer in layers:
        status = _descriptor_status(layer, require_size=True)
        if status != "ok":
            return _fail(status)
        digest = layer["digest"]
        algorithm = digest.split(":", 1)[0]
        if algorithm not in allowed:
            return _fail("digest-algorithm")
        size = layer["size"]
        if max_size is not None and size > max_size:
            return _fail("size-invalid")
        media_type = layer["mediaType"]
        if (
            any(hint in media_type for hint in _FOREIGN_HINTS)
            and not allow_foreign
        ):
            return _fail("foreign-layer")
        if digest in seen_digests:
            return _fail("digest-duplicate")
        seen_digests.add(digest)
        digests.append(digest)
        total += size
    return {"ok": True, "reason": "ok", "total_size": total, "digests": digests}


def _check_index_children(
    children: Sequence[Mapping[str, Any]], options: Mapping[str, Any]
) -> Dict[str, Any]:
    """Policy checks for index child manifests (structure ran in parse_manifest)."""
    allowed = _allowed_algorithms(options)
    max_size = options.get("max_layer_size")
    seen_digests: set = set()
    total = 0
    for entry in children:
        digest = entry["digest"]
        algorithm = digest.split(":", 1)[0]
        if algorithm not in allowed:
            return _fail("digest-algorithm")
        size = entry["size"]
        if max_size is not None and size > max_size:
            return _fail("size-invalid")
        if digest in seen_digests:
            return _fail("digest-duplicate")
        seen_digests.add(digest)
        total += size
    return {"ok": True, "reason": "ok", "total_size": total}


def check_platform(platform: Any) -> Dict[str, Any]:
    """Check that a platform selector is complete and self consistent."""
    if not isinstance(platform, Mapping) or not platform:
        return _fail("platform-missing")
    os_name = platform.get("os")
    arch = platform.get("arch")
    if not isinstance(os_name, str) or os_name not in _ALLOWED_OS:
        return _fail("platform-os")
    if not isinstance(arch, str) or arch not in _ALLOWED_ARCH:
        return _fail("platform-arch")
    variant = platform.get("variant")
    if variant is None or variant == "":
        return {"ok": True, "reason": "ok", "os": os_name, "arch": arch, "variant": None}
    if not isinstance(variant, str) or variant not in _VARIANTS.get(arch, ()):
        return _fail("platform-variant")
    return {"ok": True, "reason": "ok", "os": os_name, "arch": arch, "variant": variant}


def check_annotations(
    annotations: Any, policy: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Check annotation keys and values against the annotation policy."""
    options = _policy_options(policy)
    max_key = options.get("max_key_length", 128)
    max_value = options.get("max_value_length", 512)
    denied = tuple(options.get("deny_prefixes") or ())
    reserved_prefix = options.get("reserved_prefix", "org.opencontainers.image.")
    allow_reserved = options.get("allow_reserved", True)
    if not isinstance(annotations, Mapping):
        return _fail("annotation-type")
    for key, value in annotations.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > max_key
            or any(character.isspace() for character in key)
        ):
            return _fail("annotation-key")
        if not isinstance(value, str) or len(value) > max_value:
            return _fail("annotation-value")
        # Prefix matching is literal and case sensitive: no case folding.
        for prefix in denied:
            if key.startswith(prefix):
                return _fail("annotation-denied")
        # The reserved prefix is only rejected when the policy disables it.
        if not allow_reserved and key.startswith(reserved_prefix):
            return _fail("annotation-reserved")
    return {"ok": True, "reason": "ok", "keys": sorted(annotations)}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Check several manifests, each with the policy carried by its own item."""
    results: List[Dict[str, Any]] = []
    for item in items:
        # Every item supplies its own policy; a previous item must never lend
        # its policy to the following ones.
        options = _policy_options(item.get("policy"))
        parsed = parse_manifest(item.get("manifest"))
        if not parsed["ok"]:
            results.append(_fail(parsed["reason"]))
            continue
        annotations = check_annotations(parsed["annotations"], options)
        if not annotations["ok"]:
            results.append(_fail(annotations["reason"]))
            continue
        if parsed["kind"] == "index":
            verdict = _check_index_children(parsed["manifests"], options)
            if not verdict["ok"]:
                results.append(_fail(verdict["reason"]))
                continue
            results.append(
                {
                    "ok": True,
                    "reason": "ok",
                    "kind": "index",
                    "total_size": verdict["total_size"],
                }
            )
            continue
        layers = check_layers(parsed["layers"], options)
        if not layers["ok"]:
            results.append(_fail(layers["reason"]))
            continue
        results.append(
            {"ok": True, "reason": "ok", "kind": "image", "total_size": layers["total_size"]}
        )
    return results
