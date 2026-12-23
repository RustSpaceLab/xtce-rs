"""Unit tests for CCSDS 132.0-B-3 TM Transfer Frame decoding and XTCE alarm evaluation."""

from __future__ import annotations

import struct

import pytest

import xtce

SAMPLE_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="PyTestMission">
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


def _build_tm_frame(vcid: int, fhp: int, payload: bytes, frame_len: int, fecf: bool = True) -> bytes:
    word0 = (0 << 14) | (0x123 << 4) | ((vcid & 0x7) << 1) | 0
    b4 = (fhp >> 8) & 0x07
    b5 = fhp & 0xFF
    header = struct.pack(">HBBBB", word0, 0, 0, b4, b5)
    body_len = frame_len - 6 - (2 if fecf else 0)
    padded = payload.ljust(body_len, b"\x00")[:body_len]
    frame = header + padded
    if fecf:
        frame += struct.pack(">H", _crc16_ccitt(frame))
    return frame


def test_decode_with_alarms_and_valid_range():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    # 8-byte CCSDS Space Packet: APID=0x010, seq=0xC000, len=1 (2 bytes payload), BUS_V=23000 mV (23.0 V -> WARNING)
    pkt_warn = struct.pack(">HHHH", 0x0010, 0xC000, 1, 23000)
    decoded = defn.decode(pkt_warn, include_alarms=True)
    assert decoded["__container__"] == "CCSDSPacket"
    assert abs(decoded["BUS_V"] - 23.0) < 1e-6
    assert decoded["__alarms__"] == {"BUS_V": "WARNING"}
    assert decoded["__out_of_range__"] == []

    # BUS_V = 40000 mV (40.0 V -> CRITICAL and out of ValidRange [0, 36])
    pkt_crit = struct.pack(">HHHH", 0x0010, 0xC001, 1, 40000)
    decoded_crit = defn.decode(pkt_crit, include_alarms=True)
    assert decoded_crit["__alarms__"] == {"BUS_V": "CRITICAL"}
    assert decoded_crit["__out_of_range__"] == ["BUS_V"]


def test_decode_tm_frames_reassembles_fragmented_packet():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    # Fragment an 8-byte CCSDS Space Packet across two 12-byte TM Transfer Frames (6 hdr + 4 data + 2 FECF)
    pkt = struct.pack(">HHHH", 0x0010, 0xC002, 1, 28500)  # 28.5 V (NORMAL)
    frame1 = _build_tm_frame(vcid=1, fhp=0, payload=pkt[:4], frame_len=12, fecf=True)
    frame2 = _build_tm_frame(vcid=1, fhp=0x07FF, payload=pkt[4:], frame_len=12, fecf=True)

    rows = defn.decode_tm_frames(frame1 + frame2, 12, has_fecf=True, vcid=1, include_alarms=True)
    assert len(rows) == 1
    assert abs(rows[0]["BUS_V"] - 28.5) < 1e-6
    assert rows[0]["__alarms__"] == {}
    assert rows[0]["__out_of_range__"] == []


def test_decode_tm_frames_rejects_bad_length():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    with pytest.raises(ValueError, match="not a multiple"):
        defn.decode_tm_frames(b"\x00" * 10, 12)
