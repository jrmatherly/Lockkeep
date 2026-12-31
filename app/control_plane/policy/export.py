"""Export a version's policy as a client-policies fragment tree: `claude-code/` and
`codex/` -- the export bundle's `client-policies/**`. This module produces the bytes and a tar,
nothing else."""

from __future__ import annotations

import io
import json
import tarfile

from app.control_plane.model import (
    document_fleet, document_has_policy, document_site, redact)
from app.control_plane.policy.fragments import PolicyError, render_fragments, stored_part
from app.control_plane.site import site_yaml


def export_tree(document: dict) -> dict[str, str]:
    if not document_has_policy(document):
        raise PolicyError("this version has no policy section to export")
    with stored_part("policy"):
        return render_fragments(document["policy"])


def tar_bytes(tree: dict[str, str]) -> bytes:
    # Sorted entries, mtime 0 (TarInfo's default): the same tree is the same bytes.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for rel, text in sorted(tree.items()):
            data = text.encode("utf-8")
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def version_bundle(v: dict) -> dict[str, str]:
    """One published version as the export repository sees it:
    the served text verbatim, a version record, and -- when the document carries a
    policy section -- the fragment tree under client-policies/. Never a credential:
    `rendered` holds ${ENV} references only; the free-text note gets the same
    credential-shape scrub as a canary failure."""
    record = {
        "id": v["id"], "state": v["state"], "rendered_sha": v["rendered_sha"],
        "created_by": v["created_by"], "note": redact(v["note"]),
        "created_at": v["created_at"].isoformat(),
        "published_at": v["published_at"].isoformat()
        if v["published_at"] is not None else None,
    }
    files = {
        "gateway.yaml": v["rendered"],
        "version.json": json.dumps(record, indent=2) + "\n",
    }
    if document_has_policy(v["document"]):
        for rel, text in export_tree(v["document"]).items():
            files[f"client-policies/{rel}"] = text
    if document_fleet(v["document"]) is not None:
        files["fleet.json"] = json.dumps(v["document"]["fleet"], indent=2, sort_keys=True) + "\n"
    if document_site(v["document"]) is not None:
        files["site.yaml"] = site_yaml(v["document"])
    return files
