//! Compiles the bundled XTCE definitions into Rust decoders, into `OUT_DIR`.
//!
//! Panicking is the right failure mode here: a definition this project ships and expects to
//! compile must not silently degrade into a skipped test.

use std::path::{Path, PathBuf};

/// `(module name, definition, root container)`.
const CASES: &[(&str, &str, Option<&str>)] = &[
    (
        "ctim",
        "ctim/ctim_xtce_v1.xml",
        Some("CCSDSTelemetryPacket"),
    ),
    ("jpss", "jpss/jpss1_geolocation_xtce_v1.xml", None),
    // Both of these have a binary field whose width comes from PKT_LEN, and two more fields
    // after it — so their offsets are only known while decoding. They are the reason the
    // generator has a cursor at all.
    ("idex", "idex/idex_combined_science_definition.xml", None),
    ("suda", "suda/suda_combined_science_definition.xml", None),
    // No packet stream ships for this one; generating and compiling it is the check.
    ("udp", "udp_packet.xml", None),
    // Every numeric shape the emitter can produce, aligned and unaligned. The mission
    // definitions between them have one 32-bit float and no 16-bit float, all byte-aligned,
    // so without this the half-float and nine-byte-span paths would go unchecked.
    ("numeric_edges", "numeric_edges.xml", Some("NumericEdges")),
    // No bundled mission definition has a calibrator at all, so without this the whole
    // calibration path — polynomial summation order, exact integer powers, spline
    // interpolation — would be generated and never compared against anything.
    ("calibrators", "calibrators.xml", Some("Calibrated")),
    // A boolean expression that is actually a tree: an OR, an OR inside an AND, and two
    // inheritors whose branches overlap. The one bundled mission file with a
    // <BooleanExpression> has a single conjunction of equalities and nothing else.
    ("boolean_criteria", "boolean_criteria.xml", Some("Root")),
    // `leastSignificantByteFirst`, which no mission definition in reach sets at all.
    ("byte_order", "byte_order.xml", None),
    // Arrays, which are expanded into one field per element when the file is loaded. The
    // reference raises NotImplementedError for them, so this pair is all the checking there
    // is.
    ("arrays", "arrays.xml", None),
    // Aggregates, and the two nested in both directions. The reference refuses these too.
    ("aggregates", "aggregates.xml", None),
    // MIL-STD-1750A, which no mission definition uses and the reference does implement.
    ("mil_1750a", "mil_1750a.xml", None),
    // Context calibrators, which the reference also implements.
    ("context_calibrators", "context_calibrators.xml", None),
    // A telecommand: arguments, argument assignments and fixed values. The reference has no
    // command support at all, so this pair is all the checking there is. Rooted at the
    // abstract base command's container, because that is where the two specialisations meet.
    ("commands", "commands.xml", Some("CmdBaseContainer")),
];

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/spp");

    for (module, relative, root) in CASES {
        let path = testdata.join(relative);
        println!("cargo::rerun-if-changed={}", path.display());

        let db = xtce_model::XtceDb::from_path(&path)
            .unwrap_or_else(|error| panic!("{relative}: {error}"));

        let options = xtce_codegen::Options {
            root: root.map(str::to_owned),
            source_label: Some(format!("testdata/spp/{relative}")),
        };
        let source = xtce_codegen::generate(&db, &options)
            .unwrap_or_else(|error| panic!("{relative}: {error}"));

        std::fs::write(out_dir.join(format!("{module}.rs")), source)
            .unwrap_or_else(|error| panic!("{module}.rs: {error}"));
    }

    let pus_db = xtce_model::XtceDb::from_xml(ECSS_PUS_XTCE_XML)
        .unwrap_or_else(|error| panic!("ecss_pus: {error}"));
    let pus_source = xtce_codegen::generate(
        &pus_db,
        &xtce_codegen::Options {
            root: None,
            source_label: Some("ecss_pus_c.xml".to_owned()),
        },
    )
    .unwrap_or_else(|error| panic!("ecss_pus: {error}"));
    std::fs::write(out_dir.join("ecss_pus.rs"), pus_source)
        .unwrap_or_else(|error| panic!("ecss_pus.rs: {error}"));

    for (module, xml, root) in [
        ("location_in_container", LOCATION_XTCE_XML, None),
        ("repeat_entry", REPEAT_XTCE_XML, Some("RepeatBase")),
    ] {
        let db =
            xtce_model::XtceDb::from_xml(xml).unwrap_or_else(|error| panic!("{module}: {error}"));
        let source = xtce_codegen::generate(
            &db,
            &xtce_codegen::Options {
                root: root.map(str::to_owned),
                source_label: Some(format!("{module}.xml")),
            },
        )
        .unwrap_or_else(|error| panic!("{module}: {error}"));
        std::fs::write(out_dir.join(format!("{module}.rs")), source)
            .unwrap_or_else(|error| panic!("{module}.rs: {error}"));
    }
}

/// XTCE 1.2 definition exercising fixed `LocationInContainerInBits` (`previousEntry` and
/// `containerStart`, including byte-aligned gaps, sub-byte gaps, inheritance, and a gap before
/// a dynamically sized binary field).
const LOCATION_XTCE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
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

/// XTCE 1.2 definition exercising fixed-count `RepeatEntry` over both a parameter (4 unaligned
/// 12-bit sensor samples) and a nested `ContainerRefEntry`.
const REPEAT_XTCE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<SpaceSystem xmlns="http://www.omg.org/spec/XTCE/20180204" name="RepeatTest">
  <TelemetryMetaData>
    <ParameterTypeSet>
      <IntegerParameterType name="U4_T"><IntegerDataEncoding sizeInBits="4" encoding="unsigned"/></IntegerParameterType>
      <IntegerParameterType name="U8_T"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>
      <IntegerParameterType name="U12_T"><IntegerDataEncoding sizeInBits="12" encoding="unsigned"/></IntegerParameterType>
      <IntegerParameterType name="I12_T"><IntegerDataEncoding sizeInBits="12" encoding="twosComplement"/></IntegerParameterType>
    </ParameterTypeSet>
    <ParameterSet>
      <Parameter name="PKT_TYPE" parameterTypeRef="U8_T"/>
      <Parameter name="SAMPLE" parameterTypeRef="U12_T"/>
      <Parameter name="TAIL" parameterTypeRef="U8_T"/>
      <Parameter name="CH_ID" parameterTypeRef="U4_T"/>
      <Parameter name="CH_VAL" parameterTypeRef="I12_T"/>
    </ParameterSet>
    <ContainerSet>
      <SequenceContainer name="ChannelPair" abstract="true">
        <EntryList>
          <ParameterRefEntry parameterRef="CH_ID"/>
          <ParameterRefEntry parameterRef="CH_VAL"/>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="RepeatBase" abstract="true">
        <EntryList>
          <ParameterRefEntry parameterRef="PKT_TYPE"/>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="SensorBlock">
        <BaseContainer containerRef="RepeatBase">
          <RestrictionCriteria>
            <Comparison parameterRef="PKT_TYPE" value="1" useCalibratedValue="false"/>
          </RestrictionCriteria>
        </BaseContainer>
        <EntryList>
          <ParameterRefEntry parameterRef="SAMPLE">
            <RepeatEntry><Count><FixedValue>4</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="TAIL"/>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="PairBlock">
        <BaseContainer containerRef="RepeatBase">
          <RestrictionCriteria>
            <Comparison parameterRef="PKT_TYPE" value="2" useCalibratedValue="false"/>
          </RestrictionCriteria>
        </BaseContainer>
        <EntryList>
          <ContainerRefEntry containerRef="ChannelPair">
            <RepeatEntry><Count><FixedValue>3</FixedValue></Count></RepeatEntry>
          </ContainerRefEntry>
        </EntryList>
      </SequenceContainer>
    </ContainerSet>
  </TelemetryMetaData>
</SpaceSystem>"#;

/// XTCE 1.2 definition matching ECSS-E-ST-70-41C (PUS-C) telemetry frames emitted by `xtce-pus`.
const ECSS_PUS_XTCE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="ECSS_PUS_EO_Satellite" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U3_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="3" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U1_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="1" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U2_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="2" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U4_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="4" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U8_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="8" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U11_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="11" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U14_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="14" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U16_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="U32_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="VBUS_V_T" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned">
          <xtce:DefaultCalibrator>
            <xtce:PolynomialCalibrator>
              <xtce:Term exponent="0" coefficient="0.0"/>
              <xtce:Term exponent="1" coefficient="0.001"/>
            </xtce:PolynomialCalibrator>
          </xtce:DefaultCalibrator>
        </xtce:IntegerDataEncoding>
      </xtce:IntegerParameterType>
      <xtce:IntegerParameterType name="TEMP_C_T" signed="true">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="twosComplement">
          <xtce:DefaultCalibrator>
            <xtce:PolynomialCalibrator>
              <xtce:Term exponent="0" coefficient="0.0"/>
              <xtce:Term exponent="1" coefficient="0.01"/>
            </xtce:PolynomialCalibrator>
          </xtce:DefaultCalibrator>
        </xtce:IntegerDataEncoding>
      </xtce:IntegerParameterType>
      <xtce:EnumeratedParameterType name="OBC_MODE_T">
        <xtce:IntegerDataEncoding sizeInBits="8" encoding="unsigned"/>
        <xtce:EnumerationList>
          <xtce:Enumeration value="0" label="SAFE"/>
          <xtce:Enumeration value="1" label="IDLE"/>
          <xtce:Enumeration value="2" label="NOMINAL"/>
          <xtce:Enumeration value="3" label="EO_IMAGING"/>
        </xtce:EnumerationList>
      </xtce:EnumeratedParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="CCSDS_VERSION" parameterTypeRef="U3_T"/>
      <xtce:Parameter name="CCSDS_TYPE" parameterTypeRef="U1_T"/>
      <xtce:Parameter name="CCSDS_SEC_HDR" parameterTypeRef="U1_T"/>
      <xtce:Parameter name="CCSDS_APID" parameterTypeRef="U11_T"/>
      <xtce:Parameter name="CCSDS_SEQ_FLAGS" parameterTypeRef="U2_T"/>
      <xtce:Parameter name="CCSDS_SEQ_COUNT" parameterTypeRef="U14_T"/>
      <xtce:Parameter name="CCSDS_DATA_LEN" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="PUS_VERSION" parameterTypeRef="U4_T"/>
      <xtce:Parameter name="PUS_TIME_REF" parameterTypeRef="U4_T"/>
      <xtce:Parameter name="PUS_SERVICE" parameterTypeRef="U8_T"/>
      <xtce:Parameter name="PUS_SUBTYPE" parameterTypeRef="U8_T"/>
      <xtce:Parameter name="PUS_MSG_COUNTER" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="PUS_DEST_ID" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="CUC_COARSE_S" parameterTypeRef="U32_T"/>
      <xtce:Parameter name="CUC_FINE_SUB" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="VERIF_REQ_ID" parameterTypeRef="U32_T"/>
      <xtce:Parameter name="VERIF_FAIL_CODE" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="HK_SID" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="OBC_UPTIME_S" parameterTypeRef="U32_T"/>
      <xtce:Parameter name="OBC_VBUS_V" parameterTypeRef="VBUS_V_T"/>
      <xtce:Parameter name="OBC_TEMP_C" parameterTypeRef="TEMP_C_T"/>
      <xtce:Parameter name="OBC_MODE" parameterTypeRef="OBC_MODE_T"/>
      <xtce:Parameter name="EVENT_ID" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="EVENT_AUX_U16" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="MEM_ID" parameterTypeRef="U8_T"/>
      <xtce:Parameter name="MEM_ADDR" parameterTypeRef="U32_T"/>
      <xtce:Parameter name="MEM_LEN" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="MEM_CRC16" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="SCHED_ENABLED" parameterTypeRef="U8_T"/>
      <xtce:Parameter name="SCHED_PENDING" parameterTypeRef="U16_T"/>
      <xtce:Parameter name="PEC_CRC16" parameterTypeRef="U16_T"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket" abstract="true">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="CCSDS_VERSION"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_TYPE"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEC_HDR"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_APID"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ_FLAGS"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_SEQ_COUNT"/>
          <xtce:ParameterRefEntry parameterRef="CCSDS_DATA_LEN"/>
          <xtce:ParameterRefEntry parameterRef="PUS_VERSION"/>
          <xtce:ParameterRefEntry parameterRef="PUS_TIME_REF"/>
          <xtce:ParameterRefEntry parameterRef="PUS_SERVICE"/>
          <xtce:ParameterRefEntry parameterRef="PUS_SUBTYPE"/>
          <xtce:ParameterRefEntry parameterRef="PUS_MSG_COUNTER"/>
          <xtce:ParameterRefEntry parameterRef="PUS_DEST_ID"/>
          <xtce:ParameterRefEntry parameterRef="CUC_COARSE_S"/>
          <xtce:ParameterRefEntry parameterRef="CUC_FINE_SUB"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_1_1_AcceptSuccess">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="1"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="1"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="VERIF_REQ_ID"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_1_2_AcceptFailure">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="1"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="2"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="VERIF_REQ_ID"/>
          <xtce:ParameterRefEntry parameterRef="VERIF_FAIL_CODE"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_1_7_CompleteSuccess">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="1"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="7"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="VERIF_REQ_ID"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_3_25_ObcHousekeeping">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="3"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="25"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="HK_SID"/>
          <xtce:ParameterRefEntry parameterRef="OBC_UPTIME_S"/>
          <xtce:ParameterRefEntry parameterRef="OBC_VBUS_V"/>
          <xtce:ParameterRefEntry parameterRef="OBC_TEMP_C"/>
          <xtce:ParameterRefEntry parameterRef="OBC_MODE"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_5_2_EventLowAnomaly">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="5"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="2"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="EVENT_ID"/>
          <xtce:ParameterRefEntry parameterRef="EVENT_AUX_U16"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_6_10_MemoryCheckReport">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="6"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="10"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="MEM_ID"/>
          <xtce:ParameterRefEntry parameterRef="MEM_ADDR"/>
          <xtce:ParameterRefEntry parameterRef="MEM_LEN"/>
          <xtce:ParameterRefEntry parameterRef="MEM_CRC16"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_11_13_ScheduleSummary">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="11"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="13"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="SCHED_ENABLED"/>
          <xtce:ParameterRefEntry parameterRef="SCHED_PENDING"/>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
      <xtce:SequenceContainer name="TM_17_2_AreYouAliveReport">
        <xtce:BaseContainer containerRef="CCSDSPacket">
          <xtce:RestrictionCriteria>
            <xtce:ComparisonList>
              <xtce:Comparison parameterRef="PUS_SERVICE" value="17"/>
              <xtce:Comparison parameterRef="PUS_SUBTYPE" value="2"/>
            </xtce:ComparisonList>
          </xtce:RestrictionCriteria>
        </xtce:BaseContainer>
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="PEC_CRC16"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;
