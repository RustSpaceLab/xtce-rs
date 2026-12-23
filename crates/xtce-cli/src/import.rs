//! `xtce import` — convert third-party spacecraft telemetry definitions into OMG XTCE 1.2 XML.
//!
//! Currently supports **OpenC3 COSMOS** (`--from cosmos`) telemetry definition files (`.txt`):
//! - `TELEMETRY <TARGET> <PACKET> <BIG_ENDIAN|LITTLE_ENDIAN> ["description"]`
//! - `APPEND_ID_ITEM` / `ID_ITEM` (discriminator fields lowered into `<BaseContainer>` +
//!   `<RestrictionCriteria>`)
//! - `APPEND_ITEM` / `ITEM` (`UINT`, `INT`, `FLOAT`, `STRING`, `BLOCK`, with explicit bit offsets
//!   mapped to `<LocationInContainerInBits referenceLocation="containerStart">`)
//! - `UNITS <FULL_NAME> <ABBR>`
//! - `POLY_READ_CONVERSION <c0> <c1> [c2 ...]` (`<PolynomialCalibrator>`)
//! - `STATE <LABEL> <VALUE> [COLOR]` (`<EnumeratedParameterType>`)
//! - `LIMITS <SET> <PERSISTENCE> <RED_LOW> <YELLOW_LOW> <YELLOW_HIGH> <RED_HIGH>`
//!   (`<DefaultAlarm><StaticAlarmRanges>` with `<WarningRange>` and `<CriticalRange>`)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::Path;

/// Source format supported by `xtce import --from <FORMAT>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum SourceFormat {
    /// OpenC3 COSMOS telemetry definition text format (`cmd_tlm/*.txt`).
    Cosmos,
}

/// CLI options for `xtce import`.
pub struct Options<'a> {
    pub from: SourceFormat,
    pub input: &'a Path,
    pub out: Option<&'a Path>,
}

const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Endian {
    Big,
    Little,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CosmosDataType {
    Uint,
    Int,
    Float,
    String,
    Block,
}

#[derive(Clone, Debug)]
struct CosmosLimits {
    red_low: f64,
    yellow_low: f64,
    yellow_high: f64,
    red_high: f64,
}

#[derive(Clone, Debug)]
struct CosmosItem {
    name: String,
    bit_offset: Option<u32>,
    bit_size: u32,
    data_type: CosmosDataType,
    id_value: Option<i128>,
    description: Option<String>,
    unit: Option<String>,
    poly_coeffs: Vec<f64>,
    states: Vec<(String, i128)>,
    limits: Option<CosmosLimits>,
}

#[derive(Clone, Debug)]
struct CosmosPacket {
    target: String,
    name: String,
    endian: Endian,
    description: Option<String>,
    items: Vec<CosmosItem>,
}

/// Runs `xtce import` from disk or `stdin` (`-`) and writes the generated XTCE 1.2 XML.
///
/// # Errors
///
/// Returns an error if reading the input, parsing the source definition, or writing output fails.
pub fn run(opts: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let source = if opts.input.as_os_str() == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .take(MAX_IMPORT_BYTES)
            .read_to_string(&mut buf)?;
        buf
    } else {
        std::fs::read_to_string(opts.input)?
    };

    let xml = match opts.from {
        SourceFormat::Cosmos => cosmos_to_xtce(&source)?,
    };

    match opts.out {
        Some(path) if path.as_os_str() != "-" => {
            std::fs::write(path, xml)?;
            eprintln!("imported {:?} definition to {}", opts.from, path.display());
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(xml.as_bytes())?;
        }
    }
    Ok(())
}

/// Converts an OpenC3 COSMOS telemetry definition text into an OMG XTCE 1.2 XML string.
///
/// # Errors
///
/// Returns a descriptive error if the input contains no valid `TELEMETRY` packets or has a
/// malformed directive.
pub fn cosmos_to_xtce(input: &str) -> Result<String, String> {
    let packets = parse_cosmos(input)?;
    if packets.is_empty() {
        return Err("no TELEMETRY packets found in COSMOS definition".to_owned());
    }
    Ok(emit_xtce_from_cosmos(&packets))
}

fn parse_cosmos(input: &str) -> Result<Vec<CosmosPacket>, String> {
    let mut packets: Vec<CosmosPacket> = Vec::new();
    let mut tokens: Vec<String> = Vec::new();

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line_no = line_idx + 1;
        tokenize_cosmos_line(raw_line, &mut tokens);
        let Some(keyword) = tokens.first() else {
            continue;
        };

        let upper = keyword.to_ascii_uppercase();
        match upper.as_str() {
            "TELEMETRY" => {
                if tokens.len() < 4 {
                    return Err(format!(
                        "line {line_no}: TELEMETRY requires <TARGET> <PACKET> <ENDIAN>"
                    ));
                }
                let endian = parse_endian(&tokens[3], line_no)?;
                packets.push(CosmosPacket {
                    target: tokens[1].clone(),
                    name: tokens[2].clone(),
                    endian,
                    description: tokens.get(4).cloned(),
                    items: Vec::new(),
                });
            }
            "APPEND_ID_ITEM" | "ID_ITEM" | "APPEND_ITEM" | "ITEM" => {
                let pkt = packets
                    .last_mut()
                    .ok_or_else(|| format!("line {line_no}: {upper} outside TELEMETRY"))?;
                pkt.items
                    .push(parse_cosmos_item_directive(&upper, &tokens, line_no)?);
            }
            "UNITS" | "POLY_READ_CONVERSION" | "STATE" | "LIMITS" => {
                if let Some(item) = packets.last_mut().and_then(|p| p.items.last_mut()) {
                    apply_cosmos_item_modifier(&upper, &tokens, line_no, item);
                }
            }
            _ => {}
        }
    }

    Ok(packets)
}

fn parse_cosmos_item_directive(
    keyword: &str,
    tokens: &[String],
    line_no: usize,
) -> Result<CosmosItem, String> {
    let has_offset = matches!(keyword, "ID_ITEM" | "ITEM");
    let has_id = matches!(keyword, "APPEND_ID_ITEM" | "ID_ITEM");
    let min_tokens = 4 + usize::from(has_offset) + usize::from(has_id);
    if tokens.len() < min_tokens {
        return Err(format!(
            "line {line_no}: {keyword} requires at least {min_tokens} tokens"
        ));
    }

    let mut idx = 2usize;
    let bit_offset = if has_offset {
        let off = parse_u32(&tokens[idx], line_no, "bit offset")?;
        idx += 1;
        Some(off)
    } else {
        None
    };
    let bit_size = parse_u32(&tokens[idx], line_no, "bit size")?;
    idx += 1;
    let data_type = parse_data_type(&tokens[idx], line_no)?;
    idx += 1;
    let id_value = if has_id {
        let id = parse_i128(&tokens[idx], line_no, "ID value")?;
        idx += 1;
        Some(id)
    } else {
        None
    };

    Ok(CosmosItem {
        name: tokens[1].clone(),
        bit_offset,
        bit_size,
        data_type,
        id_value,
        description: tokens.get(idx).cloned(),
        unit: None,
        poly_coeffs: Vec::new(),
        states: Vec::new(),
        limits: None,
    })
}

fn apply_cosmos_item_modifier(
    keyword: &str,
    tokens: &[String],
    line_no: usize,
    item: &mut CosmosItem,
) {
    match keyword {
        "UNITS" => {
            if let Some(abbr) = tokens.get(2).or_else(|| tokens.get(1)) {
                item.unit = Some(abbr.clone());
            }
        }
        "POLY_READ_CONVERSION" => {
            item.poly_coeffs.clear();
            for tok in tokens.iter().skip(1) {
                if let Ok(coeff) = tok.parse::<f64>() {
                    item.poly_coeffs.push(coeff);
                }
            }
        }
        "STATE" => {
            if tokens.len() >= 3 {
                if let Ok(val) = parse_i128(&tokens[2], line_no, "STATE value") {
                    item.states.push((tokens[1].clone(), val));
                }
            }
        }
        // LIMITS <SET> <PERSISTENCE> <RED_LOW> <YELLOW_LOW> <YELLOW_HIGH> <RED_HIGH>
        "LIMITS" if tokens.len() >= 7 => {
            if let (Ok(rl), Ok(yl), Ok(yh), Ok(rh)) = (
                tokens[3].parse::<f64>(),
                tokens[4].parse::<f64>(),
                tokens[5].parse::<f64>(),
                tokens[6].parse::<f64>(),
            ) {
                item.limits = Some(CosmosLimits {
                    red_low: rl,
                    yellow_low: yl,
                    yellow_high: yh,
                    red_high: rh,
                });
            }
        }
        _ => {}
    }
}

fn tokenize_cosmos_line(line: &str, out: &mut Vec<String>) {
    out.clear();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            chars.next();
            let mut tok = String::new();
            for c in chars.by_ref() {
                if c == quote {
                    break;
                }
                tok.push(c);
            }
            out.push(tok);
        } else {
            let mut tok = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() || c == '#' {
                    break;
                }
                tok.push(c);
                chars.next();
            }
            out.push(tok);
        }
    }
}

fn parse_endian(tok: &str, line_no: usize) -> Result<Endian, String> {
    match tok.to_ascii_uppercase().as_str() {
        "BIG_ENDIAN" => Ok(Endian::Big),
        "LITTLE_ENDIAN" => Ok(Endian::Little),
        _ => Err(format!(
            "line {line_no}: expected BIG_ENDIAN or LITTLE_ENDIAN, got {tok:?}"
        )),
    }
}

fn parse_data_type(tok: &str, line_no: usize) -> Result<CosmosDataType, String> {
    match tok.to_ascii_uppercase().as_str() {
        "UINT" => Ok(CosmosDataType::Uint),
        "INT" => Ok(CosmosDataType::Int),
        "FLOAT" => Ok(CosmosDataType::Float),
        "STRING" => Ok(CosmosDataType::String),
        "BLOCK" => Ok(CosmosDataType::Block),
        _ => Err(format!(
            "line {line_no}: unsupported COSMOS data type {tok:?}"
        )),
    }
}

fn parse_u32(tok: &str, line_no: usize, label: &str) -> Result<u32, String> {
    tok.parse::<u32>()
        .map_err(|_| format!("line {line_no}: invalid {label} {tok:?}"))
}

fn parse_i128(tok: &str, line_no: usize, label: &str) -> Result<i128, String> {
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16)
            .map_err(|_| format!("line {line_no}: invalid hex {label} {tok:?}"))
    } else {
        tok.parse::<i128>()
            .map_err(|_| format!("line {line_no}: invalid {label} {tok:?}"))
    }
}

fn emit_xtce_from_cosmos(packets: &[CosmosPacket]) -> String {
    let target_name = packets
        .first()
        .map_or("COSMOS_Mission", |p| p.target.as_str());

    let shared_prefix_len = compute_shared_id_prefix(packets);
    let has_base = packets.len() > 1 && shared_prefix_len > 0;

    let mut out = String::with_capacity(8192);
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = write!(
        out,
        "<xtce:SpaceSystem xmlns:xtce=\"http://www.omg.org/spec/XTCE/20180204\" name=\""
    );
    push_xml_escaped(&mut out, target_name);
    let _ = writeln!(out, "\">");
    let _ = writeln!(out, "  <xtce:TelemetryMetaData>");

    // Collect unique parameter definitions: key -> (type_name, endian, &CosmosItem)
    let mut param_defs: BTreeMap<String, (String, Endian, &CosmosItem)> = BTreeMap::new();
    for pkt in packets {
        for (item_idx, item) in pkt.items.iter().enumerate() {
            let param_name = if (has_base && item_idx < shared_prefix_len) || packets.len() == 1 {
                item.name.clone()
            } else {
                format!("{}_{}", pkt.name, item.name)
            };
            let type_name = format!("{param_name}_Type");
            param_defs
                .entry(param_name)
                .or_insert((type_name, pkt.endian, item));
        }
    }

    // 1. ParameterTypeSet
    let _ = writeln!(out, "    <xtce:ParameterTypeSet>");
    for (type_name, endian, item) in param_defs.values() {
        append_parameter_type_xml(&mut out, type_name, *endian, item);
    }
    let _ = writeln!(out, "    </xtce:ParameterTypeSet>");

    // 2. ParameterSet
    let _ = writeln!(out, "    <xtce:ParameterSet>");
    for (param_name, (type_name, _, item)) in &param_defs {
        append_parameter_xml(&mut out, param_name, type_name, item.description.as_deref());
    }
    let _ = writeln!(out, "    </xtce:ParameterSet>");

    // 3. ContainerSet
    let _ = writeln!(out, "    <xtce:ContainerSet>");
    let base_name = format!("{target_name}_BasePacket");
    if has_base {
        let _ = write!(out, "      <xtce:SequenceContainer name=\"");
        push_xml_escaped(&mut out, &base_name);
        let _ = writeln!(out, "\" abstract=\"true\">");
        let _ = writeln!(out, "        <xtce:EntryList>");
        if let Some(first_pkt) = packets.first() {
            for item in first_pkt.items.iter().take(shared_prefix_len) {
                append_entry_xml(&mut out, &item.name, item.bit_offset);
            }
        }
        let _ = writeln!(out, "        </xtce:EntryList>");
        let _ = writeln!(out, "      </xtce:SequenceContainer>");
    }

    for pkt in packets {
        append_container_xml(
            &mut out,
            pkt,
            has_base,
            &base_name,
            shared_prefix_len,
            packets.len() == 1,
        );
    }

    let _ = writeln!(out, "    </xtce:ContainerSet>");
    let _ = writeln!(out, "  </xtce:TelemetryMetaData>");
    let _ = writeln!(out, "</xtce:SpaceSystem>");
    out
}

fn compute_shared_id_prefix(packets: &[CosmosPacket]) -> usize {
    if packets.len() < 2 {
        return 0;
    }
    let Some(first) = packets.first() else {
        return 0;
    };
    let mut prefix = 0usize;
    let mut has_id = false;
    for (idx, item) in first.items.iter().enumerate() {
        let all_match = packets.iter().skip(1).all(|pkt| {
            pkt.items.get(idx).is_some_and(|other| {
                other.name == item.name
                    && other.bit_size == item.bit_size
                    && other.data_type == item.data_type
                    && other.bit_offset == item.bit_offset
            })
        });
        if !all_match {
            break;
        }
        if item.id_value.is_some()
            || packets
                .iter()
                .any(|pkt| pkt.items.get(idx).is_some_and(|i| i.id_value.is_some()))
        {
            has_id = true;
        }
        prefix += 1;
    }
    if has_id { prefix } else { 0 }
}

fn append_parameter_type_xml(out: &mut String, type_name: &str, endian: Endian, item: &CosmosItem) {
    let byte_order = match endian {
        Endian::Big => "mostSignificantByteFirst",
        Endian::Little => "leastSignificantByteFirst",
    };

    if !item.states.is_empty()
        && matches!(item.data_type, CosmosDataType::Uint | CosmosDataType::Int)
    {
        append_enumerated_type_xml(out, type_name, byte_order, item);
        return;
    }

    match item.data_type {
        CosmosDataType::Uint | CosmosDataType::Int => {
            append_integer_type_xml(out, type_name, byte_order, item);
        }
        CosmosDataType::Float => {
            append_float_type_xml(out, type_name, byte_order, item);
        }
        CosmosDataType::String => {
            let _ = write!(out, "      <xtce:StringParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\">");
            let _ = writeln!(out, "        <xtce:StringDataEncoding encoding=\"UTF-8\">");
            let _ = writeln!(
                out,
                "          <xtce:SizeInBits><xtce:Fixed><xtce:FixedValue>{}</xtce:FixedValue></xtce:Fixed></xtce:SizeInBits>",
                item.bit_size
            );
            let _ = writeln!(out, "        </xtce:StringDataEncoding>");
            let _ = writeln!(out, "      </xtce:StringParameterType>");
        }
        CosmosDataType::Block => {
            let _ = write!(out, "      <xtce:BinaryParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\">");
            let _ = writeln!(out, "        <xtce:BinaryDataEncoding>");
            let _ = writeln!(
                out,
                "          <xtce:SizeInBits><xtce:FixedValue>{}</xtce:FixedValue></xtce:SizeInBits>",
                item.bit_size
            );
            let _ = writeln!(out, "        </xtce:BinaryDataEncoding>");
            let _ = writeln!(out, "      </xtce:BinaryParameterType>");
        }
    }
}

fn append_enumerated_type_xml(
    out: &mut String,
    type_name: &str,
    byte_order: &str,
    item: &CosmosItem,
) {
    let coding = if item.data_type == CosmosDataType::Int {
        "twosComplement"
    } else {
        "unsigned"
    };
    let _ = write!(out, "      <xtce:EnumeratedParameterType name=\"");
    push_xml_escaped(out, type_name);
    let _ = writeln!(out, "\">");
    append_units_xml(out, item.unit.as_deref());
    let _ = writeln!(
        out,
        "        <xtce:IntegerDataEncoding sizeInBits=\"{}\" encoding=\"{coding}\" byteOrder=\"{byte_order}\"/>",
        item.bit_size
    );
    let _ = writeln!(out, "        <xtce:EnumerationList>");
    for (label, val) in &item.states {
        let _ = write!(out, "          <xtce:Enumeration value=\"{val}\" label=\"");
        push_xml_escaped(out, label);
        let _ = writeln!(out, "\"/>");
    }
    let _ = writeln!(out, "        </xtce:EnumerationList>");
    let _ = writeln!(out, "      </xtce:EnumeratedParameterType>");
}

fn append_integer_type_xml(out: &mut String, type_name: &str, byte_order: &str, item: &CosmosItem) {
    let coding = if item.data_type == CosmosDataType::Int {
        "twosComplement"
    } else {
        "unsigned"
    };
    let _ = write!(out, "      <xtce:IntegerParameterType name=\"");
    push_xml_escaped(out, type_name);
    let _ = writeln!(out, "\">");
    append_units_xml(out, item.unit.as_deref());
    if item.poly_coeffs.is_empty() {
        let _ = writeln!(
            out,
            "        <xtce:IntegerDataEncoding sizeInBits=\"{}\" encoding=\"{coding}\" byteOrder=\"{byte_order}\"/>",
            item.bit_size
        );
    } else {
        let _ = writeln!(
            out,
            "        <xtce:IntegerDataEncoding sizeInBits=\"{}\" encoding=\"{coding}\" byteOrder=\"{byte_order}\">",
            item.bit_size
        );
        append_poly_calibrator_xml(out, &item.poly_coeffs);
        let _ = writeln!(out, "        </xtce:IntegerDataEncoding>");
    }
    if let Some(limits) = &item.limits {
        append_limits_xml(out, limits);
    }
    let _ = writeln!(out, "      </xtce:IntegerParameterType>");
}

fn append_float_type_xml(out: &mut String, type_name: &str, byte_order: &str, item: &CosmosItem) {
    let _ = write!(out, "      <xtce:FloatParameterType name=\"");
    push_xml_escaped(out, type_name);
    let _ = writeln!(out, "\">");
    append_units_xml(out, item.unit.as_deref());
    if item.poly_coeffs.is_empty() {
        let _ = writeln!(
            out,
            "        <xtce:FloatDataEncoding sizeInBits=\"{}\" encoding=\"IEEE754_1985\" byteOrder=\"{byte_order}\"/>",
            item.bit_size
        );
    } else {
        let _ = writeln!(
            out,
            "        <xtce:FloatDataEncoding sizeInBits=\"{}\" encoding=\"IEEE754_1985\" byteOrder=\"{byte_order}\">",
            item.bit_size
        );
        append_poly_calibrator_xml(out, &item.poly_coeffs);
        let _ = writeln!(out, "        </xtce:FloatDataEncoding>");
    }
    if let Some(limits) = &item.limits {
        append_limits_xml(out, limits);
    }
    let _ = writeln!(out, "      </xtce:FloatParameterType>");
}

fn append_units_xml(out: &mut String, unit: Option<&str>) {
    if let Some(u) = unit {
        let _ = write!(out, "        <xtce:UnitSet><xtce:Unit>");
        push_xml_escaped(out, u);
        let _ = writeln!(out, "</xtce:Unit></xtce:UnitSet>");
    }
}

fn append_poly_calibrator_xml(out: &mut String, coeffs: &[f64]) {
    let _ = writeln!(out, "          <xtce:DefaultCalibrator>");
    let _ = writeln!(out, "            <xtce:PolynomialCalibrator>");
    for (exp, &coeff) in coeffs.iter().enumerate() {
        let _ = writeln!(
            out,
            "              <xtce:Term exponent=\"{exp}\" coefficient=\"{coeff}\"/>"
        );
    }
    let _ = writeln!(out, "            </xtce:PolynomialCalibrator>");
    let _ = writeln!(out, "          </xtce:DefaultCalibrator>");
}

fn append_limits_xml(out: &mut String, limits: &CosmosLimits) {
    let _ = writeln!(out, "        <xtce:DefaultAlarm>");
    let _ = writeln!(out, "          <xtce:StaticAlarmRanges>");
    let _ = writeln!(
        out,
        "            <xtce:WarningRange minInclusive=\"{}\" maxInclusive=\"{}\"/>",
        limits.yellow_low, limits.yellow_high
    );
    let _ = writeln!(
        out,
        "            <xtce:CriticalRange minInclusive=\"{}\" maxInclusive=\"{}\"/>",
        limits.red_low, limits.red_high
    );
    let _ = writeln!(out, "          </xtce:StaticAlarmRanges>");
    let _ = writeln!(out, "        </xtce:DefaultAlarm>");
}

fn append_parameter_xml(
    out: &mut String,
    param_name: &str,
    type_name: &str,
    description: Option<&str>,
) {
    let _ = write!(out, "      <xtce:Parameter name=\"");
    push_xml_escaped(out, param_name);
    let _ = write!(out, "\" parameterTypeRef=\"");
    push_xml_escaped(out, type_name);
    if let Some(desc) = description {
        let _ = write!(out, "\" shortDescription=\"");
        push_xml_escaped(out, desc);
    }
    let _ = writeln!(out, "\"/>");
}

fn append_container_xml(
    out: &mut String,
    pkt: &CosmosPacket,
    has_base: bool,
    base_name: &str,
    shared_prefix_len: usize,
    single_packet: bool,
) {
    let _ = write!(out, "      <xtce:SequenceContainer name=\"");
    push_xml_escaped(out, &pkt.name);
    if let Some(desc) = pkt.description.as_deref() {
        let _ = write!(out, "\" shortDescription=\"");
        push_xml_escaped(out, desc);
    }
    let _ = writeln!(out, "\">");

    if has_base {
        let _ = write!(out, "        <xtce:BaseContainer containerRef=\"");
        push_xml_escaped(out, base_name);
        let _ = writeln!(out, "\">");
        let id_items: Vec<&CosmosItem> = pkt
            .items
            .iter()
            .take(shared_prefix_len)
            .filter(|i| i.id_value.is_some())
            .collect();
        if !id_items.is_empty() {
            let _ = writeln!(out, "          <xtce:RestrictionCriteria>");
            if id_items.len() == 1 {
                if let Some(item) = id_items.first() {
                    if let Some(val) = item.id_value {
                        let _ = write!(out, "            <xtce:Comparison parameterRef=\"");
                        push_xml_escaped(out, &item.name);
                        let _ = writeln!(out, "\" value=\"{val}\" useCalibratedValue=\"false\"/>");
                    }
                }
            } else {
                let _ = writeln!(out, "            <xtce:ComparisonList>");
                for item in id_items {
                    if let Some(val) = item.id_value {
                        let _ = write!(out, "              <xtce:Comparison parameterRef=\"");
                        push_xml_escaped(out, &item.name);
                        let _ = writeln!(out, "\" value=\"{val}\" useCalibratedValue=\"false\"/>");
                    }
                }
                let _ = writeln!(out, "            </xtce:ComparisonList>");
            }
            let _ = writeln!(out, "          </xtce:RestrictionCriteria>");
        }
        let _ = writeln!(out, "        </xtce:BaseContainer>");
    }

    let _ = writeln!(out, "        <xtce:EntryList>");
    let start = if has_base { shared_prefix_len } else { 0 };
    for item in pkt.items.iter().skip(start) {
        if single_packet {
            append_entry_xml(out, &item.name, item.bit_offset);
        } else {
            append_prefixed_entry_xml(out, &pkt.name, &item.name, item.bit_offset);
        }
    }
    let _ = writeln!(out, "        </xtce:EntryList>");
    let _ = writeln!(out, "      </xtce:SequenceContainer>");
}

fn append_prefixed_entry_xml(
    out: &mut String,
    pkt_name: &str,
    item_name: &str,
    bit_offset: Option<u32>,
) {
    if let Some(offset) = bit_offset {
        let _ = write!(out, "          <xtce:ParameterRefEntry parameterRef=\"");
        push_xml_escaped(out, pkt_name);
        out.push('_');
        push_xml_escaped(out, item_name);
        let _ = writeln!(out, "\">");
        let _ = writeln!(
            out,
            "            <xtce:LocationInContainerInBits referenceLocation=\"containerStart\"><xtce:FixedValue>{offset}</xtce:FixedValue></xtce:LocationInContainerInBits>"
        );
        let _ = writeln!(out, "          </xtce:ParameterRefEntry>");
    } else {
        let _ = write!(out, "          <xtce:ParameterRefEntry parameterRef=\"");
        push_xml_escaped(out, pkt_name);
        out.push('_');
        push_xml_escaped(out, item_name);
        let _ = writeln!(out, "\"/>");
    }
}

fn append_entry_xml(out: &mut String, param_ref: &str, bit_offset: Option<u32>) {
    if let Some(offset) = bit_offset {
        let _ = write!(out, "          <xtce:ParameterRefEntry parameterRef=\"");
        push_xml_escaped(out, param_ref);
        let _ = writeln!(out, "\">");
        let _ = writeln!(
            out,
            "            <xtce:LocationInContainerInBits referenceLocation=\"containerStart\"><xtce:FixedValue>{offset}</xtce:FixedValue></xtce:LocationInContainerInBits>"
        );
        let _ = writeln!(out, "          </xtce:ParameterRefEntry>");
    } else {
        let _ = write!(out, "          <xtce:ParameterRefEntry parameterRef=\"");
        push_xml_escaped(out, param_ref);
        let _ = writeln!(out, "\"/>");
    }
}

fn push_xml_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use xtce_decode::{AlarmLevel, Decoder};
    use xtce_model::XtceDb;

    use super::cosmos_to_xtce;

    const SAMPLE_COSMOS: &str = r#"
# OpenC3 COSMOS CubeSat Telemetry Definition
TELEMETRY CUBESAT HK_PKT BIG_ENDIAN "OBC Housekeeping Packet"
  APPEND_ID_ITEM PKT_ID 16 UINT 0x0100 "Packet Identifier"
  APPEND_ITEM VBUS 16 UINT "Bus voltage"
    UNITS Volts V
    POLY_READ_CONVERSION 0.0 0.001
    LIMITS DEFAULT 1 22.0 24.5 30.5 32.0
  APPEND_ITEM MODE 8 UINT "Spacecraft mode"
    STATE SAFE 0 YELLOW
    STATE NOMINAL 1 GREEN
    STATE IMAGING 2 GREEN

TELEMETRY CUBESAT ADCS_PKT BIG_ENDIAN "ADCS Attitude Packet"
  APPEND_ID_ITEM PKT_ID 16 UINT 0x0200 "Packet Identifier"
  APPEND_ITEM RATE_Z 32 FLOAT "Z-axis angular rate"
    UNITS deg/s deg/s
"#;

    #[test]
    fn imports_cosmos_to_valid_xtce_and_decodes_packets_with_alarms() {
        let xml = cosmos_to_xtce(SAMPLE_COSMOS).expect("converts COSMOS to XTCE");
        let db = XtceDb::from_xml(&xml).expect("XTCE loads cleanly");
        assert!(db.unsupported().is_empty(), "{:?}", db.unsupported());

        let decoder = Decoder::new(&db).expect("builds decoder");

        // HK_PKT: PKT_ID=0x0100, VBUS=23000 mV (23.0 V -> Warning), MODE=2 (IMAGING)
        let hk_bytes: [u8; 5] = [0x01, 0x00, 0x59, 0xD8, 0x02];
        let hk_pkt = decoder.decode(&hk_bytes).expect("decodes HK_PKT");
        assert_eq!(
            db.name(db.container(hk_pkt.container()).expect("container").name),
            "HK_PKT"
        );
        let vbus = hk_pkt.get_by_name("HK_PKT_VBUS").expect("VBUS");
        assert!((vbus.eng.as_f64().expect("f64") - 23.0).abs() < 1e-6);
        assert_eq!(vbus.alarm_level(&db), AlarmLevel::Warning);
        assert_eq!(
            hk_pkt
                .get_by_name("HK_PKT_MODE")
                .expect("MODE")
                .eng
                .as_str(),
            Some("IMAGING")
        );

        // ADCS_PKT: PKT_ID=0x0200, RATE_Z=1.5f32
        let mut adcs_bytes = vec![0x02, 0x00];
        adcs_bytes.extend_from_slice(&1.5_f32.to_be_bytes());
        let adcs_pkt = decoder.decode(&adcs_bytes).expect("decodes ADCS_PKT");
        assert_eq!(
            db.name(db.container(adcs_pkt.container()).expect("container").name),
            "ADCS_PKT"
        );
        assert!(
            (adcs_pkt
                .get_by_name("ADCS_PKT_RATE_Z")
                .expect("RATE_Z")
                .eng
                .as_f64()
                .expect("f64")
                - 1.5)
                .abs()
                < 1e-6
        );
    }
}
