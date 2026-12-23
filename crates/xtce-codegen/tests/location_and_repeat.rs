//! Plan-level tests for fixed `LocationInContainerInBits` and fixed-count `RepeatEntry`.

use xtce_codegen::{CodegenError, Options};
use xtce_model::XtceDb;

fn wrap(types: &str, parameters: &str, containers: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<SpaceSystem xmlns="http://www.omg.org/spec/XTCE/20180204" name="T">
  <TelemetryMetaData>
    <ParameterTypeSet>{types}</ParameterTypeSet>
    <ParameterSet>{parameters}</ParameterSet>
    <ContainerSet>{containers}</ContainerSet>
  </TelemetryMetaData>
</SpaceSystem>"#
    )
}

#[test]
fn nested_container_start_is_relative_to_subcontainer() {
    let xml = wrap(
        r#"<IntegerParameterType name="U8"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>"#,
        r#"<Parameter name="HDR" parameterTypeRef="U8"/><Parameter name="A" parameterTypeRef="U8"/><Parameter name="B" parameterTypeRef="U8"/>"#,
        r#"
        <SequenceContainer name="Inner" abstract="true">
          <EntryList>
            <ParameterRefEntry parameterRef="A">
              <LocationInContainerInBits referenceLocation="containerStart"><FixedValue>8</FixedValue></LocationInContainerInBits>
            </ParameterRefEntry>
            <ParameterRefEntry parameterRef="B">
              <LocationInContainerInBits referenceLocation="containerStart"><FixedValue>24</FixedValue></LocationInContainerInBits>
            </ParameterRefEntry>
          </EntryList>
        </SequenceContainer>
        <SequenceContainer name="Outer">
          <EntryList>
            <ParameterRefEntry parameterRef="HDR"/>
            <ContainerRefEntry containerRef="Inner"/>
          </EntryList>
        </SequenceContainer>"#,
    );

    let db = XtceDb::from_xml(&xml).expect("loads");
    let plan = xtce_codegen::plan(
        &db,
        &Options {
            root: Some("Outer".to_owned()),
            source_label: None,
        },
    )
    .expect("plans");
    let outer = &plan.containers[0];
    let spans: Vec<(&str, Option<(usize, u32)>)> = outer
        .fields
        .iter()
        .map(|f| (f.xtce_name.as_str(), f.static_span()))
        .collect();
    assert_eq!(
        spans,
        vec![
            ("HDR", Some((0, 8))),
            // Inner starts at bit 8, so containerStart + 8 = 16, containerStart + 24 = 32.
            ("A", Some((16, 8))),
            ("B", Some((32, 8))),
        ]
    );
    assert_eq!(outer.bit_length, Some(40));
}

#[test]
fn location_after_dynamic_width_is_refused() {
    let xml = wrap(
        r#"
        <IntegerParameterType name="U8"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>
        <BinaryParameterType name="B">
          <BinaryDataEncoding>
            <SizeInBits>
              <DynamicValue>
                <ParameterInstanceRef parameterRef="N" useCalibratedValue="false"/>
                <LinearAdjustment slope="8" intercept="0"/>
              </DynamicValue>
            </SizeInBits>
          </BinaryDataEncoding>
        </BinaryParameterType>"#,
        r#"<Parameter name="N" parameterTypeRef="U8"/><Parameter name="D" parameterTypeRef="B"/><Parameter name="TAIL" parameterTypeRef="U8"/>"#,
        r#"<SequenceContainer name="P"><EntryList>
          <ParameterRefEntry parameterRef="N"/>
          <ParameterRefEntry parameterRef="D"/>
          <ParameterRefEntry parameterRef="TAIL">
            <LocationInContainerInBits referenceLocation="previousEntry"><FixedValue>8</FixedValue></LocationInContainerInBits>
          </ParameterRefEntry>
        </EntryList></SequenceContainer>"#,
    );

    let db = XtceDb::from_xml(&xml).expect("loads");
    let err = xtce_codegen::generate(&db, &Options::default()).expect_err("must refuse");
    assert!(
        matches!(err, CodegenError::Unsupported { ref element, .. } if element == "LocationInContainerInBits"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn repeat_handles_collisions_keywords_and_digits() {
    let xml = wrap(
        r#"<IntegerParameterType name="U8"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>"#,
        r#"
        <Parameter name="SAMPLE" parameterTypeRef="U8"/>
        <Parameter name="SAMPLE_0" parameterTypeRef="U8"/>
        <Parameter name="type" parameterTypeRef="U8"/>
        <Parameter name="2FAST" parameterTypeRef="U8"/>"#,
        r#"<SequenceContainer name="P"><EntryList>
          <ParameterRefEntry parameterRef="SAMPLE">
            <RepeatEntry><Count><FixedValue>2</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="SAMPLE_0"/>
          <ParameterRefEntry parameterRef="type">
            <RepeatEntry><Count><FixedValue>2</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="2FAST">
            <RepeatEntry><Count><FixedValue>2</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
        </EntryList></SequenceContainer>"#,
    );

    let db = XtceDb::from_xml(&xml).expect("loads");
    let plan = xtce_codegen::plan(&db, &Options::default()).expect("plans");
    let idents: Vec<&str> = plan.containers[0]
        .fields
        .iter()
        .map(|f| f.ident.as_str())
        .collect();
    assert_eq!(
        idents,
        vec![
            "sample_0",
            "sample_1",
            "sample_0_2",
            "type_0",
            "type_1",
            "f_2fast_0",
            "f_2fast_1",
        ]
    );
    // And the generated Rust parses cleanly.
    let source = xtce_codegen::generate(&db, &Options::default()).expect("generates");
    assert!(!source.contains("unparsable output"));
}

#[test]
fn repeat_zero_and_combined_location_advance_cursor() {
    let xml = wrap(
        r#"<IntegerParameterType name="U8"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>"#,
        r#"<Parameter name="A" parameterTypeRef="U8"/><Parameter name="SKIP" parameterTypeRef="U8"/><Parameter name="B" parameterTypeRef="U8"/>"#,
        r#"<SequenceContainer name="P"><EntryList>
          <ParameterRefEntry parameterRef="A"/>
          <ParameterRefEntry parameterRef="SKIP">
            <LocationInContainerInBits referenceLocation="previousEntry"><FixedValue>8</FixedValue></LocationInContainerInBits>
            <RepeatEntry><Count><FixedValue>0</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
          <ParameterRefEntry parameterRef="B">
            <RepeatEntry><Count><FixedValue>2</FixedValue></Count></RepeatEntry>
          </ParameterRefEntry>
        </EntryList></SequenceContainer>"#,
    );

    let db = XtceDb::from_xml(&xml).expect("loads");
    let plan = xtce_codegen::plan(&db, &Options::default()).expect("plans");
    let p = &plan.containers[0];
    let spans: Vec<(&str, Option<(usize, u32)>)> = p
        .fields
        .iter()
        .map(|f| (f.xtce_name.as_str(), f.static_span()))
        .collect();
    assert_eq!(
        spans,
        vec![
            ("A", Some((0, 8))),
            ("B_0", Some((16, 8))),
            ("B_1", Some((24, 8))),
        ]
    );
    assert_eq!(p.bit_length, Some(32));
}

#[test]
fn nested_repeat_exceeding_4096_fields_is_refused() {
    let xml = wrap(
        r#"<IntegerParameterType name="U8"><IntegerDataEncoding sizeInBits="8" encoding="unsigned"/></IntegerParameterType>"#,
        r#"<Parameter name="X" parameterTypeRef="U8"/>"#,
        r#"
        <SequenceContainer name="Inner" abstract="true">
          <EntryList>
            <ParameterRefEntry parameterRef="X">
              <RepeatEntry><Count><FixedValue>100</FixedValue></Count></RepeatEntry>
            </ParameterRefEntry>
          </EntryList>
        </SequenceContainer>
        <SequenceContainer name="Outer">
          <EntryList>
            <ContainerRefEntry containerRef="Inner">
              <RepeatEntry><Count><FixedValue>50</FixedValue></Count></RepeatEntry>
            </ContainerRefEntry>
          </EntryList>
        </SequenceContainer>"#,
    );

    let db = XtceDb::from_xml(&xml).expect("loads");
    let err = xtce_codegen::generate(
        &db,
        &Options {
            root: Some("Outer".to_owned()),
            source_label: None,
        },
    )
    .expect_err("must refuse");
    assert!(
        matches!(err, CodegenError::Unsupported { ref element, .. } if element == "RepeatEntry"),
        "unexpected error: {err:?}"
    );
}
