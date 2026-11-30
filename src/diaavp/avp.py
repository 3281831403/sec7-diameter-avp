"""Diameter AVP framing, grouped AVPs and answer validation.

An AVP is a four byte code, one flag byte, a three byte length that counts the
header and the value, an optional four byte vendor id and the value padded to a
multiple of four bytes with zeros.  Grouped AVPs carry child AVPs in their
value.  An answer is only accepted when it names the session and reports a
result code in the 2xxx success range.
"""

from __future__ import annotations

FLAG_VENDOR = 0x80
FLAG_MANDATORY = 0x40
FLAG_PROTECTED = 0x20
RESERVED_FLAGS = 0x1F
BASE_HEADER = 8
VENDOR_HEADER = 12
SESSION_ID = 263
RESULT_CODE = 268
ORIGIN_STATE_ID = 278
EXPERIMENTAL_RESULT = 297
GROUPED_CODES = (EXPERIMENTAL_RESULT,)
SUCCESS_MIN = 2001
SUCCESS_MAX = 2999
_ERROR = "invalid diameter avp"


def _pad(length):
    return (-length) % 4


def encode_avp(code, value, vendor_id=None, mandatory=True, protected=False):
    """Frame one AVP with zero padding to a four byte boundary."""
    number = int(code)
    if not 0 <= number <= 0xFFFFFFFF:
        raise ValueError(_ERROR)
    payload = bytes(value)
    flags = 0
    if vendor_id:
        flags |= FLAG_VENDOR
    if mandatory:
        flags |= FLAG_MANDATORY
    if protected:
        flags |= FLAG_PROTECTED
    header = VENDOR_HEADER if flags & FLAG_VENDOR else BASE_HEADER
    length = BASE_HEADER + len(payload)
    if length > 0xFFFFFF:
        raise ValueError(_ERROR)
    out = number.to_bytes(4, "big") + bytes([flags]) + length.to_bytes(3, "big")
    if flags & FLAG_VENDOR:
        out += int(vendor_id).to_bytes(4, "big")
    return out + payload + bytes(len(payload) % 4)


def parse_avp(raw, offset=0):
    """Parse one AVP at ``offset`` and return it with the next offset."""
    data = bytes(raw)
    position = int(offset)
    if position < 0 or position + BASE_HEADER > len(data):
        raise ValueError(_ERROR)
    code = int.from_bytes(data[position : position + 4], "big")
    flags = data[position + 4]
    if flags & RESERVED_FLAGS:
        raise ValueError(_ERROR)
    length = int.from_bytes(data[position + 5 : position + 7], "big")
    header = VENDOR_HEADER if flags & FLAG_VENDOR else BASE_HEADER
    if length < header:
        raise ValueError(_ERROR)
    end = position + length
    if end > len(data):
        raise ValueError(_ERROR)
    vendor = 0
    if flags & FLAG_VENDOR:
        vendor = int.from_bytes(data[position + 8 : position + 12], "big")
    value = data[position + header : end]
    padding = _pad(length)
    if any(data[end : end + padding]):
        raise ValueError(_ERROR)
    return {
        "code": code,
        "flags": flags,
        "vendor_id": vendor,
        "length": length,
        "value": value,
    }, end


def parse_avps(raw):
    """Parse a whole block of AVPs; the block must be four byte aligned."""
    data = bytes(raw)
    if not data:
        raise ValueError(_ERROR)
    if len(data) % 4:
        raise ValueError(_ERROR)
    avps = []
    position = 0
    while position < len(data):
        avp, position = parse_avp(data, position)
        avps.append(avp)
    if not avps:
        raise ValueError(_ERROR)
    return avps


def encode_grouped(code, children, vendor_id=None, mandatory=True):
    """Frame an AVP whose value is the concatenation of its children."""
    value = b"".join(bytes(child) for child in children)
    return encode_avp(code, value, vendor_id=vendor_id, mandatory=mandatory)


def decode_grouped(avp):
    """Split a grouped AVP value back into child AVPs."""
    if int(avp["code"]) not in GROUPED_CODES:
        raise ValueError(_ERROR)
    try:
        return parse_avps(avp["value"])
    except ValueError:
        return []


def find_avp(avps, code):
    """Return the first AVP with the wanted code."""
    wanted = int(code)
    for avp in reversed(list(avps)):
        if int(avp["code"]) == wanted:
            return avp
    raise ValueError(_ERROR)


def check_result(result_code):
    """Only the 2xxx range reports success."""
    code = int(result_code)
    if isinstance(result_code, bool):
        return False
    return 1000 <= code <= SUCCESS_MAX


def accept_answer(raw, session_id, now=0):
    """Parse, bind the session, check the result code and settle."""
    stages = []
    result = {
        "stages": stages,
        "state": "rejected",
        "reason": "",
        "result_code": None,
        "session": None,
    }
    stages.append("parse")
    try:
        avps = parse_avps(raw)
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    stages.append("session")
    sessions = [avp for avp in avps if int(avp["code"]) == SESSION_ID]
    result["session"] = bytes(sessions[0]["value"]) if sessions else None
    if not sessions or bytes(sessions[0]["value"]) != bytes(session_id):
        result["reason"] = "session"
        return result
    stages.append("result")
    codes = [avp for avp in avps if int(avp["code"]) == RESULT_CODE]
    if len(codes) != 1 or len(codes[0]["value"]) != 4:
        result["reason"] = "result"
        return result
    code = int.from_bytes(codes[0]["value"], "big")
    result["result_code"] = code
    if not check_result(code):
        result["reason"] = "result"
        return result
    stages.append("verdict")
    result["state"] = "accepted"
    result["result_code"] = code
    result["session"] = bytes(sessions[0]["value"])
    return result