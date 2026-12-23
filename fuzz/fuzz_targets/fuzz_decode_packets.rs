#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use xtce_decode::{Decoder, ccsds::PacketIter};
use xtce_model::XtceDb;

const SAMPLE_XTCE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<SpaceSystem xmlns="http://www.omg.org/spec/XTCE/20180204" name="FuzzMission">
  <TelemetryMetaData>
    <ParameterTypeSet>
      <IntegerParameterType name="U3">
        <IntegerDataEncoding sizeInBits="3" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="U1">
        <IntegerDataEncoding sizeInBits="1" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="U2">
        <IntegerDataEncoding sizeInBits="2" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="U11">
        <IntegerDataEncoding sizeInBits="11" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="U14">
        <IntegerDataEncoding sizeInBits="14" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="U16">
        <IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
      </IntegerParameterType>
      <IntegerParameterType name="S16">
        <IntegerDataEncoding sizeInBits="16" encoding="twosComplement"/>
      </IntegerParameterType>
      <FloatParameterType name="F32">
        <FloatDataEncoding sizeInBits="32" encoding="IEEE754_1985">
          <DefaultCalibrator>
            <PolynomialCalibrator>
              <Term exponent="0" coefficient="0.5"/>
              <Term exponent="1" coefficient="2.0"/>
            </PolynomialCalibrator>
          </DefaultCalibrator>
        </FloatDataEncoding>
      </FloatParameterType>
      <EnumeratedParameterType name="ModeEnum">
        <IntegerDataEncoding sizeInBits="8" encoding="unsigned"/>
        <EnumerationList>
          <Enumeration value="0" label="SAFE"/>
          <Enumeration value="1" label="NOMINAL"/>
          <Enumeration value="2" label="SCIENCE"/>
        </EnumerationList>
      </EnumeratedParameterType>
      <StringParameterType name="TagStr">
        <StringDataEncoding encoding="UTF-8">
          <SizeInBits><Fixed><FixedValue>32</FixedValue></Fixed></SizeInBits>
        </StringDataEncoding>
      </StringParameterType>
    </ParameterTypeSet>
    <ParameterSet>
      <Parameter name="VERSION" parameterTypeRef="U3"/>
      <Parameter name="TYPE" parameterTypeRef="U1"/>
      <Parameter name="SEC_HDR" parameterTypeRef="U1"/>
      <Parameter name="APID" parameterTypeRef="U11"/>
      <Parameter name="SEQ_FLAGS" parameterTypeRef="U2"/>
      <Parameter name="SEQ_COUNT" parameterTypeRef="U14"/>
      <Parameter name="PKT_LEN" parameterTypeRef="U16"/>
      <Parameter name="TEMP" parameterTypeRef="S16"/>
      <Parameter name="VOLTAGE" parameterTypeRef="F32"/>
      <Parameter name="MODE" parameterTypeRef="ModeEnum"/>
      <Parameter name="TAG" parameterTypeRef="TagStr"/>
    </ParameterSet>
    <ContainerSet>
      <SequenceContainer name="CCSDSTelemetryPacket">
        <EntryList>
          <ParameterRefEntry parameterRef="VERSION"/>
          <ParameterRefEntry parameterRef="TYPE"/>
          <ParameterRefEntry parameterRef="SEC_HDR"/>
          <ParameterRefEntry parameterRef="APID"/>
          <ParameterRefEntry parameterRef="SEQ_FLAGS"/>
          <ParameterRefEntry parameterRef="SEQ_COUNT"/>
          <ParameterRefEntry parameterRef="PKT_LEN"/>
        </EntryList>
      </SequenceContainer>
      <SequenceContainer name="HousekeepingPacket">
        <BaseContainer containerRef="CCSDSTelemetryPacket">
          <RestrictionCriteria>
            <Comparison parameterRef="APID" value="100"/>
          </RestrictionCriteria>
        </BaseContainer>
        <EntryList>
          <ParameterRefEntry parameterRef="TEMP"/>
          <ParameterRefEntry parameterRef="VOLTAGE"/>
          <ParameterRefEntry parameterRef="MODE"/>
          <ParameterRefEntry parameterRef="TAG"/>
        </EntryList>
      </SequenceContainer>
    </ContainerSet>
  </TelemetryMetaData>
</SpaceSystem>"#;

fn sample_db() -> &'static XtceDb {
    static DB: OnceLock<XtceDb> = OnceLock::new();
    DB.get_or_init(|| XtceDb::from_xml(SAMPLE_XTCE).expect("sample XTCE parses"))
}

fuzz_target!(|data: &[u8]| {
    let db = sample_db();
    let Ok(decoder) = Decoder::with_root(db, "CCSDSTelemetryPacket") else {
        return;
    };

    let _ = decoder.decode(data);

    for item in PacketIter::new(data, 0) {
        if let Ok(packet) = item {
            let _ = decoder.decode(packet.bytes());
        } else {
            break;
        }
    }

    for item in PacketIter::new(data, 4) {
        if let Ok(packet) = item {
            let _ = decoder.decode(packet.bytes());
        } else {
            break;
        }
    }
});
