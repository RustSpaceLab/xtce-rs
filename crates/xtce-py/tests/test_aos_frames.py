"""Unit tests for CCSDS 732.0-B-4 AOS Transfer Frame decoding."""

from __future__ import annotations

import struct

import pytest

import xtce

SAMPLE_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="AosTestMission">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U16">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned" byteOrder="mostSignificantByteFirst"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="BusVoltageType">
        <xtce:UnitSet><xtce:Unit>V</xtce:Unit></xtce:UnitSet>
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned" byteOrder="mostSignificantByteFirst">
          <xtce:DefaultCalibrator>
            <xtce:PolynomialCalibrator>
              <xtce:Term exponent="0" coefficient="0.0"/>
              <xtce:Term exponent="1" coefficient="0.001"/>
            </xtce:PolynomialCalibrator>
          </xtce:DefaultCalibrator>
        </xtce:IntegerDataEncoding>
        <xtce:ValidRangeSet>
          <xtce:ValidRange minInclusive="0.0" maxInclusive="36.0"/>
        </xtce:ValidRangeSet>
        <xtce:DefaultAlarm>
          <xtce:StaticAlarmRanges>
            <xtce:WarningRange minInclusive="24.5" maxInclusive="30.5"/>
            <xtce:CriticalRange minInclusive="22.0" maxInclusive="32.0"/>
          </xtce:StaticAlarmRanges>
        </xtce:DefaultAlarm>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="PKT_ID" parameterTypeRef="U16"/>
      <xtce:Parameter name="PKT_SEQ" parameterTypeRef="U16"/>
      <xtce:Parameter name="PKT_LEN" parameterTypeRef="U16"/>
      <xtce:Parameter name="BUS_V" parameterTypeRef="BusVoltageType"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="PKT_ID"/>
          <xtce:ParameterRefEntry parameterRef="PKT_SEQ"/>
          <xtce:ParameterRefEntry parameterRef="PKT_LEN"/>
          <xtce:ParameterRefEntry parameterRef="BUS_V"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"""


def _crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _build_aos_frame(
    vcid: int,
    fhp: int,
    payload: bytes,
    frame_len: int,
    *,
    scid: int = 0x42,
    frame_count: int = 0,
    insert_zone: bytes = b"",
    has_ocf: bool = False,
    has_fecf: bool = False,
) -> bytes:
    word0 = (1 << 14) | ((scid & 0xFF) << 6) | (vcid & 0x3F)
    fc0 = (frame_count >> 16) & 0xFF
    fc1 = (frame_count >> 8) & 0xFF
    fc2 = frame_count & 0xFF
    header = struct.pack(">HBBBB", word0, fc0, fc1, fc2, 0)
    mpdu = struct.pack(">H", fhp & 0x07FF)
    trailer_len = (4 if has_ocf else 0) + (2 if has_fecf else 0)
    body_len = frame_len - 6 - len(insert_zone) - 2 - trailer_len
    padded = payload.ljust(body_len, b"\x00")[:body_len]
    frame = header + insert_zone + mpdu + padded
    if has_ocf:
        frame += b"\x00\x00\x00\x00"
    if has_fecf:
        frame += struct.pack(">H", _crc16_ccitt(frame))
    return frame


def test_decode_aos_frames_reassembles_with_insert_zone_ocf_fecf():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    # 8-byte CCSDS Space Packet fragmented across two 20-byte AOS frames:
    # 6 hdr + 2 insert_zone + 2 mpdu + 4 data + 4 OCF + 2 FECF = 20 bytes
    pkt = struct.pack(">HHHH", 0x0010, 0xC005, 1, 23000)  # 23.0 V -> WARNING
    other_vc = _build_aos_frame(
        vcid=12,
        fhp=0,
        payload=b"\xFF" * 4,
        frame_len=20,
        insert_zone=b"\xAA\xBB",
        has_ocf=True,
        has_fecf=True,
    )
    frame1 = _build_aos_frame(
        vcid=42,
        fhp=0,
        payload=pkt[:4],
        frame_len=20,
        frame_count=1,
        insert_zone=b"\xAA\xBB",
        has_ocf=True,
        has_fecf=True,
    )
    frame2 = _build_aos_frame(
        vcid=42,
        fhp=0x07FF,
        payload=pkt[4:],
        frame_len=20,
        frame_count=2,
        insert_zone=b"\xAA\xBB",
        has_ocf=True,
        has_fecf=True,
    )

    rows = defn.decode_aos_frames(
        other_vc + frame1 + frame2,
        20,
        insert_zone_length=2,
        has_ocf=True,
        has_fecf=True,
        vcid=42,
        include_alarms=True,
    )
    assert len(rows) == 1
    assert rows[0]["__container__"] == "CCSDSPacket"
    assert abs(rows[0]["BUS_V"] - 23.0) < 1e-6
    assert rows[0]["__alarms__"] == {"BUS_V": "WARNING"}
    assert rows[0]["__out_of_range__"] == []


def test_decode_aos_frames_rejects_invalid_args():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    with pytest.raises(ValueError, match="greater than 0"):
        defn.decode_aos_frames(b"", 0)
    with pytest.raises(ValueError, match="not a multiple"):
        defn.decode_aos_frames(b"\x00" * 10, 12)
    with pytest.raises(ValueError, match="0..=63"):
        defn.decode_aos_frames(b"\x00" * 12, 12, vcid=64)
