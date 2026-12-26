"""Unit tests for CCSDS 732.1-B-2 USLP Transfer Frame decoding."""

from __future__ import annotations

import struct

import pytest

import xtce

SAMPLE_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="UslpTestMission">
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

USLP_VERSION = 12
USLP_FHP_IDLE = 0xFFFE
USLP_FHP_NO_HEADER = 0xFFFF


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


def _build_uslp_frame(
    vcid: int,
    map_id: int,
    fhp: int,
    tfdz: bytes,
    *,
    scid: int = 0x0123,
    vcf_count_bytes: bytes = b"",
    insert_zone: bytes = b"",
    ocf: bytes | None = None,
    has_fecf: bool = False,
) -> bytes:
    vcf_count_len = len(vcf_count_bytes)
    has_ocf = ocf is not None
    tfdf_header = struct.pack(">BH", 0x00, fhp & 0xFFFF)
    total_len = (
        7
        + vcf_count_len
        + len(insert_zone)
        + len(tfdf_header)
        + len(tfdz)
        + (4 if has_ocf else 0)
        + (2 if has_fecf else 0)
    )
    word0 = (
        (USLP_VERSION << 28)
        | ((scid & 0xFFFF) << 12)
        | ((vcid & 0x3F) << 5)
        | ((map_id & 0x0F) << 1)
    )
    flags = ((1 if has_ocf else 0) << 3) | (vcf_count_len & 0x07)
    header = struct.pack(">IHB", word0, total_len - 1, flags) + vcf_count_bytes
    frame = header + insert_zone + tfdf_header + tfdz
    if ocf is not None:
        frame += ocf
    if has_fecf:
        frame += struct.pack(">H", _crc16_ccitt(frame))
    return frame


def test_decode_uslp_frames_reassembles_with_insert_zone_ocf_fecf_vcf_and_filters():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    # 8-byte CCSDS Space Packet fragmented across two USLP frames with:
    # 2-byte VCF count, 2-byte Insert Zone, 4-byte OCF, and 2-byte FECF.
    pkt = struct.pack(">HHHH", 0x0010, 0xC005, 1, 23000)  # 23.0 V -> WARNING
    insert_zone = b"\xAA\xBB"
    ocf = b"\x01\x02\x03\x04"

    frame1 = _build_uslp_frame(
        vcid=42,
        map_id=7,
        fhp=0,
        tfdz=pkt[:4],
        vcf_count_bytes=b"\x00\x01",
        insert_zone=insert_zone,
        ocf=ocf,
        has_fecf=True,
    )
    wrong_vc = _build_uslp_frame(
        vcid=12,
        map_id=7,
        fhp=0,
        tfdz=b"\xFF" * 4,
        vcf_count_bytes=b"\x00\x01",
        insert_zone=insert_zone,
        ocf=ocf,
        has_fecf=True,
    )
    wrong_map = _build_uslp_frame(
        vcid=42,
        map_id=3,
        fhp=0,
        tfdz=b"\xEE" * 4,
        vcf_count_bytes=b"\x00\x01",
        insert_zone=insert_zone,
        ocf=ocf,
        has_fecf=True,
    )
    idle = _build_uslp_frame(
        vcid=42,
        map_id=7,
        fhp=USLP_FHP_IDLE,
        tfdz=b"\xDD" * 4,
        vcf_count_bytes=b"\x00\x02",
        insert_zone=insert_zone,
        ocf=ocf,
        has_fecf=True,
    )
    frame2 = _build_uslp_frame(
        vcid=42,
        map_id=7,
        fhp=USLP_FHP_NO_HEADER,
        tfdz=pkt[4:],
        vcf_count_bytes=b"\x00\x03",
        insert_zone=insert_zone,
        ocf=ocf,
        has_fecf=True,
    )

    stream = frame1 + wrong_vc + wrong_map + idle + frame2
    rows = defn.decode_uslp_frames(
        stream,
        insert_zone_length=2,
        has_fecf=True,
        vcid=42,
        map_id=7,
        include_alarms=True,
    )
    assert len(rows) == 1
    assert rows[0]["__container__"] == "CCSDSPacket"
    assert abs(rows[0]["BUS_V"] - 23.0) < 1e-6
    assert rows[0]["__alarms__"] == {"BUS_V": "WARNING"}
    assert rows[0]["__out_of_range__"] == []

    # Filtering to an unused MAP ID yields no decoded packets.
    assert (
        defn.decode_uslp_frames(
            stream,
            insert_zone_length=2,
            has_fecf=True,
            vcid=42,
            map_id=15,
        )
        == []
    )


def test_decode_uslp_frames_rejects_invalid_args():
    defn = xtce.Definition.from_string(SAMPLE_XML)
    with pytest.raises(ValueError, match="0..=63"):
        defn.decode_uslp_frames(b"", vcid=64)
    with pytest.raises(ValueError, match="0..=15"):
        defn.decode_uslp_frames(b"", map_id=16)
    with pytest.raises(ValueError, match="trailing incomplete"):
        defn.decode_uslp_frames(b"\xC0\x00\x00")
    bad_frame = bytearray(
        _build_uslp_frame(
            vcid=1,
            map_id=1,
            fhp=0,
            tfdz=struct.pack(">HHHH", 0x0010, 0xC005, 1, 25000),
            has_fecf=True,
        )
    )
    bad_frame[-1] ^= 0xFF
    with pytest.raises(ValueError, match="FECF"):
        defn.decode_uslp_frames(bytes(bad_frame), has_fecf=True)
