# -*- coding: utf-8 -*-
"""toolset_digest.py - implementation of mcp-tool-set-digest/1.

Why Canari needs this: our own attestation says an artifact's bytes are what we
hashed, but says nothing about *what the server actually serves*. The registry
discussion (#82) converged on a separate, independently reproducible digest of
the `tools/list` answer, `mcp-tool-set-digest/1`, with three reference
implementations and 92 conformance vectors. Re-deriving our own would isolate us
from every producer and consumer already using it, so we implement the published
one.

Rule source: https://github.com/alexar76/mcp-tool-set-digest (SPEC.md). The
conventions that are easy to get wrong, all pinned by vectors:

  * depth is measured from the tool (level 2), limit 512 - a projection is read
    at level 2, so a value 511 deep under a tool is the deepest that still counts;
  * ordering is by UTF-16 *code units*, not code points, for names and for every
    object's members (U+1F600 sorts before U+E000);
  * non-string `description` becomes "", non-object `inputSchema` becomes {},
    and `outputSchema` is present only when the tool carried an object;
  * numbers are formatted the way ECMAScript's Number::toString writes the
    double (1e+21, 1e-7, 0.000001), and integers beyond 2**53-1 become the
    nearest double first;
  * strings unescape to text, then an unpaired surrogate is TSD-TEXT.
"""
import base64
import binascii
import hashlib
import json
import math

CONTRACT_MEMBERS = ("name", "description", "inputSchema", "outputSchema")
MAX_LEVEL = 512
# A projection is a tool's contract entry or its extras; the tools array is
# level 1 and a tool is level 2 (SPEC.md section 12).
PROJECTION_LEVEL = 2

MAX_SAFE_INTEGER = 2 ** 53 - 1


class DigestError(Exception):
    """A tool set the specification gives no digest (SPEC.md section 10)."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


# --- value checks -------------------------------------------------------------------------------

def _utf16_key(text):
    """Sort key: UTF-16 code units as unsigned integers.

    Comparing the big-endian encoding of the code units is the same order, and
    it keeps astral characters where RFC 8785 wants them (a surrogate pair sorts
    before U+E000).
    """
    return text.encode("utf-16-be", "surrogatepass")


def _has_lone_surrogate(text):
    for ch in text:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            return True
    return False


def _projection_depth_ok(value):
    """True when nothing inside `value` sits deeper than MAX_LEVEL.

    `value` is read at PROJECTION_LEVEL (a tool's own level), matching the
    reference convention that makes the 509/510 vectors split where they do.
    """
    stack = [(value, PROJECTION_LEVEL)]
    while stack:
        item, at = stack.pop()
        if at > MAX_LEVEL:
            return False
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, at + 1))
    return True


def _check_numbers(value):
    """Raise TSD-NUMBER when an int/float has no IEEE-754 double."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, float):
            if not math.isfinite(item):
                raise DigestError("TSD-NUMBER", "value has no IEEE 754 double")
        elif isinstance(item, int) and not isinstance(item, bool):
            if abs(item) > MAX_SAFE_INTEGER and not math.isfinite(float(item)):
                raise DigestError("TSD-NUMBER", "integer has no IEEE 754 double")


def _check_text(value):
    """Raise TSD-TEXT on an unpaired surrogate in a string or a member name."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for k, v in item.items():
                if isinstance(k, str) and _has_lone_surrogate(k):
                    raise DigestError("TSD-TEXT", "member name holds an unpaired surrogate")
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            if _has_lone_surrogate(item):
                raise DigestError("TSD-TEXT", "string holds an unpaired surrogate")


# --- canonical form (RFC 8785 as the spec narrows it) -------------------------------------------

_ESCAPES = {
    '"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
    "\n": "\\n", "\r": "\\r", "\t": "\\t",
}


def _quote(text):
    out = ['"']
    for ch in text:
        esc = _ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _es_number(value):
    """ECMAScript Number.prototype.toString for a double."""
    from decimal import Decimal

    if isinstance(value, bool):
        raise TypeError("bool is not a number")
    if isinstance(value, int):
        if abs(value) <= MAX_SAFE_INTEGER:
            return str(value)
        value = float(value)          # nearest double, per section 3 item 3
    if not math.isfinite(value):
        raise DigestError("TSD-NUMBER", "value has no IEEE 754 double")
    if value == 0:
        return "0"                    # -0 prints as 0
    if value < 0:
        return "-" + _es_number(-value)

    # repr() is the shortest round-tripping decimal, the same digit sequence
    # ECMAScript uses. Decimal keeps the scale so the exponent is exact.
    sign, digits_tuple, exp = Decimal(repr(value)).as_tuple()
    digits = "".join(str(d) for d in digits_tuple)
    n = exp + len(digits)             # decimal point position, counted from the left
    digits = digits.rstrip("0") or "0"
    k = len(digits)

    if -6 < n <= 21:
        if n >= k:
            return digits + "0" * (n - k)
        if n > 0:
            return digits[:n] + "." + digits[n:]
        return "0." + "0" * (-n) + digits
    head = digits[0] + ("." + digits[1:] if k > 1 else "")
    return head + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))


def canonical(value):
    """RFC 8785 text of a parsed value."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, (int, float)):
        return _es_number(value)
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value, key=_utf16_key):
            parts.append(_quote(key) + ":" + canonical(value[key]))
        return "{" + ",".join(parts) + "}"
    raise TypeError("cannot canonicalise %r" % (type(value),))


def sri(data):
    """sha256-<base64> over the given bytes (the spec's text form)."""
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()


def hexdigest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


# --- reading the input (section 3) ---------------------------------------------------------------

def read_tools(value):
    """The tools array from an array, a tools/list result, or a JSON-RPC response."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        if "tools" in value and "result" in value:
            raise DigestError("TSD-TOOL", "input holds both tools and result")
        if "nextCursor" in value:
            raise DigestError("TSD-PAGE", "result still carries nextCursor")
        if "tools" in value:
            return value["tools"]
        result = value.get("result")
        if isinstance(result, dict):
            if "nextCursor" in result:
                raise DigestError("TSD-PAGE", "result still carries nextCursor")
            if "tools" in result:
                return result["tools"]
    raise DigestError("TSD-TOOL", "no tools array in the input")


def _tool(tool):
    if not isinstance(tool, dict):
        raise DigestError("TSD-TOOL", "element is not an object")
    name = tool.get("name")
    if not isinstance(name, str) or not name:
        raise DigestError("TSD-TOOL", "tool has no non-empty string name")
    return tool


def contract_entry(tool):
    tool = _tool(tool)
    entry = {
        "name": tool["name"],
        "description": tool["description"] if isinstance(tool.get("description"), str) else "",
        "inputSchema": tool["inputSchema"] if isinstance(tool.get("inputSchema"), dict) else {},
    }
    if isinstance(tool.get("outputSchema"), dict):
        entry["outputSchema"] = tool["outputSchema"]
    return entry


def extras_of(tool):
    tool = _tool(tool)
    return {k: v for k, v in tool.items() if k not in CONTRACT_MEMBERS}


def extras_object(tools):
    by_name = {}
    for tool in tools:
        extra = extras_of(tool)
        if not extra:
            continue
        name = tool["name"]
        if name in by_name:
            raise DigestError("TSD-NAME", "two tools named %r both carry extras" % name)
        by_name[name] = extra
    return {"tools": by_name} if by_name else None


def ordered(entries):
    """By name in UTF-16 code units; ties by each entry's canonical UTF-8 bytes."""
    return sorted(entries, key=lambda e: (_utf16_key(e["name"]),
                                          canonical(e).encode("utf-8")))


# --- the two digests -----------------------------------------------------------------------------

def contract(tools):
    entries = [contract_entry(t) for t in tools]
    # Validate before sorting: the tie-break key is the entry's canonical text,
    # and an entry holding an unpaired surrogate cannot be encoded at all. The
    # set has no digest in that case, so the check has to come first.
    for entry in entries:
        if not _projection_depth_ok(entry):
            raise DigestError("TSD-DEPTH", "contract entry nested deeper than 512")
        _check_numbers(entry)
        _check_text(entry)
    entries = ordered(entries)
    text = canonical(entries)
    return {"digest": sri(text.encode("utf-8")),
            "hex": hexdigest(text.encode("utf-8")),
            "canonical": text}


def extras(tools):
    obj = extras_object(tools)
    if obj is None:
        return {"digest": None}
    for extra in obj["tools"].values():
        if not _projection_depth_ok(extra):
            raise DigestError("TSD-DEPTH", "extras nested deeper than 512")
        _check_numbers(extra)
        _check_text(extra)
    text = canonical(obj)
    return {"digest": sri(text.encode("utf-8")),
            "hex": hexdigest(text.encode("utf-8")),
            "canonical": text}


def _raise_recursion_limit():
    """A 512-deep value needs ~1500 Python frames; the default limit is 1000.

    Raised only for the duration of the call and restored afterwards, so we do
    not change the host process's settings.
    """
    import contextlib
    import sys

    @contextlib.contextmanager
    def _cm():
        old = sys.getrecursionlimit()
        if old < 20000:
            sys.setrecursionlimit(20000)
        try:
            yield
        finally:
            sys.setrecursionlimit(old)
    return _cm()


def both(value):
    """{'contract': …, 'extras': …} from parsed JSON or JSON text.

    Set-level codes (TSD-PAGE / TSD-TOOL) take the whole set with them; TSD-NAME
    only affects extras (section 10).
    """
    if isinstance(value, (str, bytes)):
        try:
            parsed = json.loads(value)
        except RecursionError:
            return {"contract": {"error": "TSD-DEPTH"},
                    "extras": {"error": "TSD-DEPTH"}}
        except ValueError as e:
            raise DigestError("TSD-TOOL", "input is not JSON: %s" % e)
    else:
        parsed = value

    try:
        tools = read_tools(parsed)
    except DigestError as e:
        return {"contract": {"error": e.code}, "extras": {"error": e.code}}

    with _raise_recursion_limit():
        try:
            c = contract(tools)
        except DigestError as e:
            c = {"error": e.code}
        except RecursionError:
            c = {"error": "TSD-DEPTH"}
        try:
            x = extras(tools)
        except DigestError as e:
            x = {"error": e.code}
        except RecursionError:
            x = {"error": "TSD-DEPTH"}
    return {"contract": c, "extras": x}


def digests(json_text):
    """Convenience: the two text-form digests (or None/error codes) only."""
    r = both(json_text)
    return {
        "contract": r["contract"].get("digest") if "digest" in r["contract"] else r["contract"].get("error"),
        "extras": r["extras"].get("digest") if "digest" in r["extras"] else r["extras"].get("error"),
    }
