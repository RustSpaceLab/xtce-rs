//! End-to-end `#![no_std]` tests for fixed-offset `LocationInContainerInBits` and fixed-count
//! `RepeatEntry`, verified against `xtce_decode::Decoder` and bidirectional `encode`.

use xtce_codegen_e2e::{location_in_container, repeat_entry};
use xtce_decode::{Decoder, EngValue, RawValue};
use xtce_model::XtceDb;

const LOCATION_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<SpaceSystem xmlns="http://www.omg.org/spec/XTCE/20180204" name="LocationTest">
  <TelemetryMetaData>
    <ParameterTypeSet>
      <IntegerParameterType name="U5_T"><IntegerDataEncoding sizeInBits="5" encoding="unsigned"/></IntegerParameterType>
      <IntegerParameterType name="U8_T"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>
      <IntegerParameterType name="U16_T"><IntegerDataEncoding sizeInBits="16" encoding="unsigned"/></IntegerParameterType>
      <BinaryParameterType name="BLOB_T">
        <BinaryDataEncoding>
          <SizeInBits>
            <DynamicValue>
              <ParameterInstanceRef parameterRef="LEN" useCalibratedValue="false"/>
              <LinearAdjustment slope="8" intercept="0"/>
            </DynamicValue>
          </SizeInBits>
        </BinaryDataEncoding>
      </BinaryParameterType>
    </ParameterTypeSet>
    <ParameterSet>
      <Parameter name="PKT_TYPE" parameterTypeRef="U8_T"/>
      <Parameter name="SYNC" parameterTypeRef="U8_T"/>
      <Parameter name="GAP_BYTE" parameterTypeRef="U8_T"/>
      <Parameter name="SUB_BIT" parameterTypeRef="U5_T"/>
      <Parameter name="TAIL" parameterTypeRef="U16_T"/>
      <Parameter name="LEN" parameterTypeRef="U8_T"/>
      <Parameter name="BLOB" parameterTypeRef="BLOB_T"/>
      <Parameter name="AFTER" parameterTypeRef="U8_T"/>
    </ParameterSet>
    <ContainerSet>
      <SequenceContainer name="LocationBase" abstract="true">
        <EntryList>
          <ParameterRefEntry parameterRef="PKT_TYPE"/>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="LocationFixed">
        <BaseContainer containerRef="LocationBase">
          <RestrictionCriteria>
            <Comparison parameterRef="PKT_TYPE" value="1" useCalibratedValue="false"/>
          </RestrictionCriteria>
        </BaseContainer>
        <EntryList>
          <ParameterRefEntry parameterRef="SYNC"/>
          <ParameterRefEntry parameterRef="GAP_BYTE">
            <LocationInContainerInBits referenceLocation="previousEntry">
              <FixedValue>8</FixedValue>
            </LocationInContainerInBits>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="SUB_BIT">
            <LocationInContainerInBits referenceLocation="previousEntry">
              <FixedValue>3</FixedValue>
            </LocationInContainerInBits>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="TAIL">
            <LocationInContainerInBits referenceLocation="containerStart">
              <FixedValue>40</FixedValue>
            </LocationInContainerInBits>
          </ParameterRefEntry>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="LocationDynamic">
        <BaseContainer containerRef="LocationBase">
          <RestrictionCriteria>
            <Comparison parameterRef="PKT_TYPE" value="2" useCalibratedValue="false"/>
          </RestrictionCriteria>
        </BaseContainer>
        <EntryList>
          <ParameterRefEntry parameterRef="LEN"/>
          <ParameterRefEntry parameterRef="BLOB">
            <LocationInContainerInBits referenceLocation="previousEntry">
              <FixedValue>8</FixedValue>
            </LocationInContainerInBits>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="AFTER"/>
        </EntryList>
      </SequenceContainer>
    </ContainerSet>
  </TelemetryMetaData>
</SpaceSystem>"#;

#[test]
fn fixed_location_matches_interpreter_and_roundtrips_with_zero_gaps() {
    let db = XtceDb::from_xml(LOCATION_XML).expect("definition loads");
    let decoder = Decoder::new(&db).expect("decoder builds");

    // Layout of LocationFixed (64 bits = 8 bytes):
    //   [0..8)   PKT_TYPE = 0x01
    //   [8..16)  SYNC     = 0xA5
    //   [16..24) gap      = 0x00
    //   [24..32) GAP_BYTE = 0x3C
    //   [32..35) gap      = 0b000
    //   [35..40) SUB_BIT  = 0b10110 (22)
    //   [40..48) gap      = 0x00
    //   [48..64) TAIL     = 0xBEEF
    let packet: [u8; 8] = [0x01, 0xA5, 0x00, 0x3C, 0x16, 0x00, 0xBE, 0xEF];

    let interpreted = decoder.decode(&packet).expect("interpreted decode");
    let compiled = location_in_container::decode(&packet).expect("generated decode");
    assert_eq!(compiled.container_name(), "LocationFixed");

    let mut compiled_values = Vec::new();
    compiled.for_each_value(|name, raw, eng| compiled_values.push((name, raw, eng)));
    assert_eq!(compiled_values.len(), interpreted.len());

    for ((name, raw, eng), interp) in compiled_values.iter().zip(interpreted.values()) {
        let interp_name = db.name(db.parameter(interp.parameter).expect("param").name);
        assert_eq!(*name, interp_name);
        match (raw, &interp.raw) {
            (location_in_container::Value::Unsigned(a), RawValue::Unsigned(b)) => assert_eq!(a, b),
            other => panic!("{name}: raw mismatch {other:?}"),
        }
        match (eng, &interp.eng) {
            (location_in_container::Value::Unsigned(a), EngValue::Unsigned(b)) => assert_eq!(a, b),
            other => panic!("{name}: eng mismatch {other:?}"),
        }
    }

    // Verify exact offsets reported by the interpreter and generated container length.
    let expected_offsets: &[usize] = &[0, 8, 24, 35, 48];
    let actual_offsets: Vec<usize> = interpreted.values().iter().map(|v| v.bit_offset).collect();
    assert_eq!(actual_offsets, expected_offsets);
    assert_eq!(location_in_container::Locationfixed::BIT_LENGTH, 64);

    // Poison buffer to prove gap bits are explicitly zero-filled on encode.
    let mut out = [0xFFu8; 16];
    let written = compiled.encode(&mut out).expect("encode succeeds");
    assert_eq!(written, location_in_container::Locationfixed::BYTE_LEN);
    assert_eq!(&out[..written], &packet);

    // Non-zero garbage in the gap bits is ignored on decode and normalized to zero on encode.
    let dirty: [u8; 8] = [0x01, 0xA5, 0xFF, 0x3C, 0xF6, 0xEE, 0xBE, 0xEF];
    let decoded_dirty = location_in_container::decode(&dirty).expect("dirty decode");
    out.fill(0xAA);
    let written = decoded_dirty.encode(&mut out).expect("dirty encode");
    assert_eq!(&out[..written], &packet);
}

#[test]
fn gap_before_dynamic_field_matches_interpreter() {
    let db = XtceDb::from_xml(LOCATION_XML).expect("definition loads");
    let decoder = Decoder::new(&db).expect("decoder builds");

    // Layout of LocationDynamic:
    //   [0..8)   PKT_TYPE = 0x02
    //   [8..16)  LEN      = 0x03 (24 bits)
    //   [16..24) gap      = 0xAA (ignored)
    //   [24..48) BLOB     = [0xDE, 0xAD, 0x42]
    //   [48..56) AFTER    = 0x7E
    let packet: [u8; 7] = [0x02, 0x03, 0xAA, 0xDE, 0xAD, 0x42, 0x7E];

    let interpreted = decoder.decode(&packet).expect("interpreted decode");
    let compiled = location_in_container::decode(&packet).expect("generated decode");
    let location_in_container::Packet::Locationdynamic(dyn_pkt) = compiled else {
        panic!("expected LocationDynamic, got {compiled:?}");
    };

    assert_eq!(dyn_pkt.len, 3);
    assert_eq!(dyn_pkt.blob, &[0xDE, 0xAD, 0x42]);
    assert_eq!(dyn_pkt.after, 0x7E);

    let interp_blob = interpreted
        .values()
        .iter()
        .find(|v| db.name(db.parameter(v.parameter).expect("param").name) == "BLOB")
        .expect("BLOB value");
    assert_eq!(interp_blob.bit_offset, 24);
    assert!(matches!(
        &interp_blob.raw,
        RawValue::Bytes(bytes) if bytes.as_ref() == [0xDE, 0xAD, 0x42]
    ));

    let interp_after = interpreted
        .values()
        .iter()
        .find(|v| db.name(db.parameter(v.parameter).expect("param").name) == "AFTER")
        .expect("AFTER value");
    assert_eq!(interp_after.bit_offset, 48);
    assert!(matches!(interp_after.raw, RawValue::Unsigned(0x7E)));
}

#[test]
fn fixed_repeat_parameter_unrolls_and_roundtrips_bit_for_bit() {
    // Layout of SensorBlock (64 bits = 8 bytes):
    //   PKT_TYPE = 0x01           (8 bits,  0..8)
    //   SAMPLE_0 = 0x123          (12 bits, 8..20)
    //   SAMPLE_1 = 0x456          (12 bits, 20..32)
    //   SAMPLE_2 = 0x789          (12 bits, 32..44)
    //   SAMPLE_3 = 0xABC          (12 bits, 44..56)
    //   TAIL     = 0xEF           (8 bits,  56..64)
    let packet: [u8; 8] = [0x01, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xEF];

    let decoded = repeat_entry::decode(&packet).expect("SensorBlock decodes");
    let repeat_entry::Packet::Sensorblock(block) = decoded else {
        panic!("expected SensorBlock, got {decoded:?}");
    };

    assert_eq!(block.pkt_type, 0x01);
    assert_eq!(block.sample_0, 0x123);
    assert_eq!(block.sample_1, 0x456);
    assert_eq!(block.sample_2, 0x789);
    assert_eq!(block.sample_3, 0xABC);
    assert_eq!(block.tail, 0xEF);

    assert_eq!(
        repeat_entry::Sensorblock::FIELDS,
        [
            "PKT_TYPE", "SAMPLE_0", "SAMPLE_1", "SAMPLE_2", "SAMPLE_3", "TAIL"
        ]
    );
    let mut visited = Vec::new();
    block.for_each_value(|name, raw, _| visited.push((name, raw)));
    assert_eq!(
        visited,
        vec![
            ("PKT_TYPE", repeat_entry::Value::Unsigned(0x01)),
            ("SAMPLE_0", repeat_entry::Value::Unsigned(0x123)),
            ("SAMPLE_1", repeat_entry::Value::Unsigned(0x456)),
            ("SAMPLE_2", repeat_entry::Value::Unsigned(0x789)),
            ("SAMPLE_3", repeat_entry::Value::Unsigned(0xABC)),
            ("TAIL", repeat_entry::Value::Unsigned(0xEF)),
        ]
    );

    let mut out = [0x55u8; 16];
    let written = decoded.encode(&mut out).expect("encode succeeds");
    assert_eq!(written, repeat_entry::Sensorblock::BYTE_LEN);
    assert_eq!(&out[..written], &packet);
}

#[test]
fn fixed_repeat_container_unrolls_and_roundtrips_bit_for_bit() {
    // Layout of PairBlock (56 bits = 7 bytes):
    //   PKT_TYPE = 0x02            (8 bits,  0..8)
    //   CH_ID_0 = 0x1, CH_VAL_0 = -1   (4+12 bits, 0x1FFF)
    //   CH_ID_1 = 0x2, CH_VAL_1 = 100  (4+12 bits, 0x2064)
    //   CH_ID_2 = 0xF, CH_VAL_2 = -2048 (4+12 bits, 0xF800)
    let packet: [u8; 7] = [0x02, 0x1F, 0xFF, 0x20, 0x64, 0xF8, 0x00];

    let decoded = repeat_entry::decode(&packet).expect("PairBlock decodes");
    let repeat_entry::Packet::Pairblock(block) = decoded else {
        panic!("expected PairBlock, got {decoded:?}");
    };

    assert_eq!(block.ch_id_0, 0x1);
    assert_eq!(block.ch_val_0, -1);
    assert_eq!(block.ch_id_1, 0x2);
    assert_eq!(block.ch_val_1, 100);
    assert_eq!(block.ch_id_2, 0xF);
    assert_eq!(block.ch_val_2, -2048);

    let mut out = [0xAAu8; 16];
    let written = decoded.encode(&mut out).expect("encode succeeds");
    assert_eq!(written, repeat_entry::Pairblock::BYTE_LEN);
    assert_eq!(&out[..written], &packet);
}
