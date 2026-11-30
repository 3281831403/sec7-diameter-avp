"""Public smoke tests for Diameter AVP handling."""

from __future__ import annotations

import pytest

from diaavp import (
    EXPERIMENTAL_RESULT,
    FLAG_MANDATORY,
    FLAG_VENDOR,
    ORIGIN_STATE_ID,
    RESULT_CODE,
    SESSION_ID,
    accept_answer,
    check_result,
    decode_grouped,
    encode_avp,
    encode_grouped,
    find_avp,
    parse_avp,
    parse_avps,
)

SESSION = b"session-1"


def result_avp(code=2001):
    return encode_avp(RESULT_CODE, code.to_bytes(4, "big"))


def session_avp(value=SESSION):
    return encode_avp(SESSION_ID, value)


def test_avp_framing_and_padding() -> None:
    assert encode_avp(1, b"abcd") == b"\x00\x00\x00\x01\x40\x00\x00\x0cabcd"
    padded = encode_avp(1, b"abc")
    assert padded[5:8] == (11).to_bytes(3, "big")
    assert len(padded) == 12
    assert padded[-1:] == b"\x00"
    avp, next_offset = parse_avp(padded)
    assert avp["code"] == 1
    assert avp["value"] == b"abc"
    assert avp["length"] == 11
    assert next_offset == 12
    assert parse_avp(encode_avp(1, b"abcd"))[1] == 12
    with pytest.raises(ValueError):
        encode_avp(-1, b"x")


def test_parser_rejects_slack_and_missing_padding() -> None:
    first = encode_avp(1, b"abc")
    second = encode_avp(2, b"abcd")
    parsed = parse_avps(first + second)
    assert [item["code"] for item in parsed] == [1, 2]
    with pytest.raises(ValueError):
        parse_avp(first[:11])
    with pytest.raises(ValueError):
        parse_avps(b"")
    with pytest.raises(ValueError):
        parse_avp(b"\x00\x00\x00\x01\x61\x00\x00\x08")
    with pytest.raises(ValueError):
        parse_avps(encode_avp(1, b"abcd") + b"\x00\x00\x00\x00")


def test_vendor_header_changes_the_length() -> None:
    raw = encode_avp(SESSION_ID, b"session1", vendor_id=10415)
    assert raw[4] == FLAG_VENDOR | FLAG_MANDATORY
    assert raw[5:8] == (12 + 8).to_bytes(3, "big")
    assert len(raw) == 20
    avp, next_offset = parse_avp(raw)
    assert avp["code"] == SESSION_ID
    assert avp["vendor_id"] == 10415
    assert avp["value"] == b"session1"
    assert avp["flags"] == FLAG_VENDOR | FLAG_MANDATORY
    assert next_offset == 20
    with pytest.raises(ValueError):
        parse_avp(raw[:11])


def test_grouped_avps_decode_and_lookup() -> None:
    child = result_avp(2001)
    other = encode_avp(ORIGIN_STATE_ID, b"\x00\x00\x00\x01")
    group = encode_grouped(EXPERIMENTAL_RESULT, [child, other])
    avp = parse_avp(group)[0]
    assert avp["code"] == EXPERIMENTAL_RESULT
    assert [item["code"] for item in decode_grouped(avp)] == [RESULT_CODE, ORIGIN_STATE_ID]
    broken = dict(avp, value=avp["value"][:-1])
    with pytest.raises(ValueError):
        decode_grouped(broken)
    with pytest.raises(ValueError):
        decode_grouped(parse_avp(child)[0])
    avps = parse_avps(result_avp(2001) + result_avp(1001) + result_avp(3001))
    assert int.from_bytes(find_avp(avps, RESULT_CODE)["value"], "big") == 2001
    with pytest.raises(ValueError):
        find_avp(avps, 999)


def test_answer_acceptance_pipeline() -> None:
    good = accept_answer(session_avp() + result_avp(2001), SESSION)
    assert good["state"] == "accepted"
    assert good["stages"] == ["parse", "session", "result", "verdict"]
    assert good["result_code"] == 2001
    assert good["session"] == SESSION
    assert check_result(2001) is True
    assert check_result(2999) is True
    assert check_result(3000) is False
    bad_code = accept_answer(session_avp() + result_avp(1001), SESSION)
    assert bad_code["state"] == "rejected"
    assert bad_code["result_code"] is None
    assert bad_code["reason"] == "result"
    duplicate = accept_answer(session_avp() + session_avp(b"other") + result_avp(), SESSION)
    assert duplicate["reason"] == "session"
    wrong = accept_answer(session_avp(b"other") + result_avp(), SESSION)
    assert wrong["reason"] == "session"
    assert wrong["session"] is None
    assert accept_answer(b"\x00\x00\x00", SESSION)["stages"] == ["parse"]