# Canari two-tier weekly scan
import os, sys, traceback, datetime
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(HERE)

LOG_PATH = os.path.join(HERE, "out", "weekly_scan.log")

# Scheduled tasks do not inherit the interactive shell's proxy variables; without
# these, direct connections to PyPI/npm CDNs hang in SYN_SENT. Defaults match the
# machine's system proxy (Clash); override with CANARI_PROXY if it moves.
_PROXY = os.environ.get("CANARI_PROXY")  # unset by default: no proxy assumptions
if _PROXY:  # only when explicitly configured (CANARI_PROXY=...)
    os.environ.setdefault("HTTP_PROXY", _PROXY)
    os.environ.setdefault("HTTPS_PROXY", _PROXY)
    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")

def _log(msg):
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = "[%s] %s" % (ts, msg)
    print(line)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")

try:
    from canari.baseline import deep_scan_with_metadata
    _log("starting weekly scan...")
    result = deep_scan_with_metadata(
        npm_deep=int(os.environ.get("CANARI_NPM_DEEP") or "200"),
    # PyPI exposes no download ranking, so a small cap turns into alphabetical
    # truncation (measured 2026-11-12: mcp-server-fetch, position 177 of 620,
    # had never been scanned). The default is meant to cover the whole
    # "mcp-server-*" namespace, and 2026-11-25 measured how close it gets:
    # 610 of 637 in the then-current index (95.8%), not all of them. The gap is
    # partly real (mcp-server-snowflake, mcp-server-browser-use) and partly the
    # index being 370 h stale, which is why out/pypi_index_state.json now
    # records which name list the run actually used.
    pypi_deep=int(os.environ.get("CANARI_PYPI_DEEP") or "700"),
        npm_meta=int(os.environ.get("CANARI_NPM_META") or "5000"),
        pypi_meta=int(os.environ.get("CANARI_PYPI_META") or "5000"),
        dsh_meta=int(os.environ.get("CANARI_DSH_META") or "10000"),
        # re-verify this many tracked dsh components each run (0 = skip, unset = all)
        dsh_refresh=(int(os.environ["CANARI_DSH_REFRESH"])
                     if os.environ.get("CANARI_DSH_REFRESH") else None),
        # CANARI_DSH_FULL=1 attests the entire dsh market index instead of the
        # tracked subset. Off by default: it is a coverage decision (one big
        # commit the first time), not something a routine run should flip.
        dsh_full=os.environ.get("CANARI_DSH_FULL") == "1",
        # CANARI_PYPI_EXTRA=mcp-server-zoom,mcp-server-snowflake forces a scan
        # of those exact projects, bypassing the (possibly stale) simple index.
        # Body: comma or whitespace separated names.
        pypi_extra=[n for n in os.environ.get("CANARI_PYPI_EXTRA", "")
                    .replace(",", " ").split() if n],
        # Registry page size is 100, so this is really "how many version
        # records to read". 100 covers ~66-75 servers and, measured 2026-11-25,
        # contained zero deprecated entries while the wider window had 7 of 466;
        # raise it when the point of the run is to exercise that path.
        # `or "100"`: a workflow that sets the variable to an empty string (the
        # default of a string input) must not turn into int("").
        mcp_limit=int(os.environ.get("CANARI_MCP_LIMIT") or "100"),
        # CANARI_NPM_FULL=1 rotates through every npm package tagged
        # `modelcontextprotocol` (3,147 on 2026-11-25), npm_deep per run, and
        # advances out/npm_rotation.json. Off by default: it turns a ~10 min
        # scan into a ~20-40 min one.
        npm_full=os.environ.get("CANARI_NPM_FULL") == "1")
    _log("deep: %d | metadata: npm=%d pypi=%d dsh=%d" % (
        result["deep_scan"]["total"],
        result["metadata_scan"]["npm"],
        result["metadata_scan"]["pypi"],
        result["metadata_scan"]["dsh"]))
    # Record what the npm search interface reports for a fixed query. The same
    # query returned different totals from two environments on 2026-11-26 while
    # both paginated consistently; one probe per run turns that into a series.
    try:
        from canari.npm_enum import npm_search_total
        import json as _json2
        _probe = npm_search_total()
        with open(os.path.join(HERE, "out", "npm_search_state.json"), "w",
                  encoding="utf-8") as _f:
            _f.write(_json2.dumps(_probe, ensure_ascii=False, indent=1))
        _log("npm search probe: total=%s at %s" % (_probe["total"], _probe["fetched_at"]))
    except Exception as _e:
        # Record the failure as data. An absent field is indistinguishable from
        # "we never probed", which is how several provenance bugs started.
        _log("npm search probe failed: %s" % str(_e)[:120])
        try:
            import json as _json3
            import datetime as _dt
            with open(os.path.join(HERE, "out", "npm_search_state.json"), "w",
                      encoding="utf-8") as _f:
                _f.write(_json3.dumps({
                    "query": "keywords:modelcontextprotocol", "total": None,
                    "error": str(_e)[:120],
                    "fetched_at": _dt.datetime.now(_dt.timezone.utc)
                                  .strftime("%Y-%m-%dT%H:%M:%SZ")}, ensure_ascii=False, indent=1))
        except Exception:
            pass

    # canonical component-level feed (what consumers read)
    try:
        from canari.feed import write_feed
        fp_feed = write_feed(os.path.join(HERE, "out"))
        _log("feed rebuilt: %s" % fp_feed)
    except Exception as e:
        _log("feed rebuild failed: %s" % e)
    # drift report: verdict flips / same-version silent changes / findings deltas
    try:
        from canari.drift import compute_drift
        import json as _json
        rep = compute_drift(os.path.join(HERE, "out"))
        drift_dir = os.path.join(HERE, "out", "drift")
        os.makedirs(drift_dir, exist_ok=True)
        fp = os.path.join(drift_dir, "drift-%s.json" % datetime.date.today().strftime("%Y%m%d"))
        with open(fp, "w", encoding="utf-8") as f:
            _json.dump(rep, f, ensure_ascii=False, indent=1)
        _log("drift: compared=%d flips=%d silent=%d instrument=%d findings+%d findings-%d -> %s" % (
            rep["compared"], len(rep["verdict_flips"]), len(rep["silent_changes"]),
            len(rep.get("instrument_changes") or []),
            len(rep["findings_added"]), len(rep["findings_removed"]), fp))
    except Exception as e:
        _log("drift report failed: %s" % e)
    # Endpoint decay: probe a slice each run and re-derive streak verdicts.
    # One run never confirms anything by design (a verdict needs two
    # observations at least --min-gap-hours apart), so early runs reporting
    # zero findings is the mechanism working, not a failure to detect.
    try:
        from canari.monitor_cli import weekly_step
        doc = weekly_step(
            os.path.join(HERE, "out"),
            limit=int(os.environ.get("CANARI_MON_LIMIT") or "600"),
            max_probe=int(os.environ.get("CANARI_MON_PROBE") or "40"),
            timeout=int(os.environ.get("CANARI_MON_TIMEOUT") or "12"),
        )
        _log("endpoint monitor: observed=%d confirmed=%d counts=%s" % (
            doc["endpoints_observed"], doc["confirmed_findings"],
            doc["verdict_counts"]))
    except Exception as e:
        _log("endpoint monitor failed: %s" % e)
    _log("weekly scan completed OK")
except Exception as e:
    _log("FATAL: %s" % e)
    _log(traceback.format_exc())
    sys.exit(1)
