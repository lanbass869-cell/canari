# -*- coding: utf-8 -*-
import json, os, time

class FileLock:
    def __init__(self, path, timeout=30.0):
        self.path = path + '.lock'
        self.timeout = timeout
        self._fd = None
    def __enter__(self):
        os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
        self._fd = open(self.path, 'a+b')
        t0 = time.time()
        while True:
            try:
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(self._fd.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except (IOError, OSError):
                if time.time() - t0 >= self.timeout:
                    self._fd.close()
                    raise TimeoutError(
                        'lock %s after %.0fs' % (self.path, self.timeout)) from None
                time.sleep(0.5)
    def __exit__(self, *exc):
        if self._fd:
            try:
                if os.name == 'nt':
                    import msvcrt
                    self._fd.seek(0)
                    msvcrt.locking(self._fd.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fd.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
            self._fd.close()
            self._fd = None
        return False

class StateStore:
    def __init__(self, state_path):
        self.path = state_path
        self._data = self._load()
    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                pass
        return {'last_run_at': None, 'run_count': 0, 'components': {}}
    def save(self):
        self._data['last_run_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        self._data['run_count'] = self._data.get('run_count', 0) + 1
        tmp = self.path + '.tmp'
        os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self._data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)
    def get_component(self, name):
        return self._data.get('components', {}).get(name)
    def set_component(self, name, version, sha256, digest, meta=None,
                      facts_digest=None, attested_at=None, bundle=None):
        """Record what the last scan concluded about one component.

        facts_digest / attested_at / bundle exist for incremental re-attestation:
        a scanner that re-verifies every run but only re-signs when the facts
        moved needs to know (a) what the standing record's facts were, (b) how
        old the signature is, and (c) which file to keep pointing at. Old state
        files simply lack the keys, and a missing key means "re-sign".
        """
        entry = {'version': version, 'sha256': sha256, 'attestation_digest': digest}
        if meta:
            entry['meta'] = meta  # maintainers/homepage snapshot for H2 anomaly (BUG-75)
        if facts_digest:
            entry['facts_digest'] = facts_digest
        if attested_at:
            entry['attested_at'] = attested_at
        if bundle:
            entry['bundle'] = bundle
        self._data.setdefault('components', {})[name] = entry
        return entry
    def diff(self, current, prev=None):
        """Classify each component against the previous snapshot.

        ★2026-11-14: `changed` only compared sha256, so a VERSION change with an
        unchanged artifact hash was reported as "unchanged" - a downgrade
        (2.0 -> 1.0, same bytes) was invisible, as was a metadata-only re-release.
        Both are exactly the kind of movement a verification ledger must show.
        """
        prev = prev if prev is not None else self._data.get("components", {})
        new, changed, unchanged, removed = [], [], [], []
        for name, info in current.items():
            p = prev.get(name)
            if p is None:
                new.append(name)
            elif (p.get("sha256") != info.get("sha256")
                  or p.get("version") != info.get("version")):
                changed.append(name)
            else:
                unchanged.append(name)
        for name in prev:
            if name not in current:
                removed.append(name)
        return {'new': new, 'changed': changed, 'unchanged': unchanged, 'removed': removed}
    @property
    def run_count(self):
        return self._data.get('run_count', 0)
    @property
    def is_first_run(self):
        return self._data.get('run_count', 0) == 0


def export_meta_baseline(state_path, dest_path):
    """Publish only the metadata baseline: registry:name -> version/maintainers/homepage.

    out/state.json is gitignored and carries local absolute paths, so it cannot be
    shipped. But L2.5_METADATA_ANOMALY needs a previous maintainers/homepage
    snapshot, and attestations do not carry one (measured 2026-11-23: 0 of 893
    published records had subject.maintainers). Without this the weekly CI scan
    starts from an empty baseline forever, so the anomaly check can never run
    there - it would answer not_applicable every week and mean nothing.

    Writes nothing but the three fields H2 actually reads.
    """
    st = StateStore(state_path)
    slim = {}
    for key, entry in (st._data.get("components") or {}).items():
        if not isinstance(entry, dict):
            continue
        meta = entry.get("meta")
        if not isinstance(meta, dict):
            continue
        if "maintainers" not in meta and "homepage" not in meta:
            continue  # tier-2 placeholder: not a baseline
        slim[key] = {"version": entry.get("version") or "",
                     "maintainers": meta.get("maintainers") or [],
                     "homepage": meta.get("homepage") or ""}
    os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)
    tmp = dest_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "components": slim}, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, dest_path)
    return len(slim)


def seed_state_from_baseline(state_path, baseline_path):
    """Merge a published baseline back into a working state.json.

    Only fills entries that are missing or carry no usable baseline; a fresh scan
    result always wins over the published snapshot.
    """
    if not os.path.exists(baseline_path):
        return 0
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except Exception:
        return 0
    comps = doc.get("components") or {}
    if not comps:
        return 0
    st = StateStore(state_path)
    added = 0
    for key, val in comps.items():
        cur = st._data.setdefault("components", {}).get(key)
        if isinstance(cur, dict) and isinstance(cur.get("meta"), dict) and (
                "maintainers" in cur["meta"] or "homepage" in cur["meta"]):
            continue
        entry = cur if isinstance(cur, dict) else {}
        entry.setdefault("version", val.get("version") or "")
        entry.setdefault("sha256", "")
        entry.setdefault("attestation_digest", "")
        entry["meta"] = {"maintainers": val.get("maintainers") or [],
                         "homepage": val.get("homepage") or ""}
        st._data["components"][key] = entry
        added += 1
    if added:
        st.save()
    return added


def seed_component_names_from_bundles(state_path, attestations_dir, prefixes=("dsh-registry:",)):
    """Put component names back into state so a scan can re-verify them.

    ★2026-11-24: the weekly CI scan refreshes dsh by reading the names stored
    under `dsh-registry:` in state.json. CI seeds state from meta_baseline.json,
    which only holds components that once had a maintainers/homepage snapshot -
    dsh never had one. So CI found zero dsh names, rescanned nothing, and every
    dsh attestation in dataset/ aged past its TTL. The shipped snapshot went from
    1,590 dsh records to 0 and nothing would ever bring them back.

    This reads the names out of the published bundles themselves (the registry is
    in every subject) and ensures a state entry exists. Version and sha stay
    empty: the next scan fills them.
    """
    import json as _json
    import os as _os

    if not _os.path.isdir(attestations_dir):
        return 0
    st = StateStore(state_path)
    comps = st._data.setdefault("components", {})
    added = 0
    for fn in sorted(_os.listdir(attestations_dir)):
        if not fn.endswith(".json"):
            continue
        try:
            with open(_os.path.join(attestations_dir, fn), "r", encoding="utf-8") as f:
                doc = _json.load(f)
            payload = doc.get("payload") or doc.get("predicate") or {}
        except Exception:
            continue
        subject = payload.get("subject") or {}
        reg, name = subject.get("registry"), subject.get("name")
        if not reg or not name:
            continue
        key = "%s:%s" % (reg, name)
        if not any(key.startswith(p) for p in prefixes):
            continue
        if key in comps:
            continue
        comps[key] = {"version": subject.get("version") or "",
                      "sha256": "",
                      "attestation_digest": ""}
        added += 1
    if added:
        st.save()
    return added
