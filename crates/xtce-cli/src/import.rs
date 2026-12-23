//! `xtce import` — convert third-party spacecraft telemetry definitions into OMG XTCE 1.2 XML.
//!
//! Currently supports:
//! - **OpenC3 COSMOS** (`--from cosmos`) telemetry definition files (`.txt`):
//!   - `TELEMETRY <TARGET> <PACKET> <BIG_ENDIAN|LITTLE_ENDIAN> ["description"]`
//!   - `APPEND_ID_ITEM` / `ID_ITEM` (discriminator fields lowered into `<BaseContainer>` +
//!     `<RestrictionCriteria>`)
//!   - `APPEND_ITEM` / `ITEM` (`UINT`, `INT`, `FLOAT`, `STRING`, `BLOCK`, with explicit bit offsets
//!     mapped to `<LocationInContainerInBits referenceLocation="containerStart">`)
//!   - `UNITS <FULL_NAME> <ABBR>`
//!   - `POLY_READ_CONVERSION <c0> <c1> [c2 ...]` (`<PolynomialCalibrator>`)
//!   - `STATE <LABEL> <VALUE> [COLOR]` (`<EnumeratedParameterType>`)
//!   - `LIMITS <SET> <PERSISTENCE> <RED_LOW> <YELLOW_LOW> <YELLOW_HIGH> <RED_HIGH>`
//!     (`<DefaultAlarm><StaticAlarmRanges>` with `<WarningRange>` and `<CriticalRange>`)
//! - **NASA F Prime** (`--from fprime`) JSON telemetry dictionaries:
//!   - `metadata.deploymentName`
//!   - `typeDefinitions` (`kind: "enum"`, `representationType`, `enumeratedConstants`)
//!   - `telemetryChannels` (`U8`/`I8`/`U16`/`I16`/`U32`/`I32`/`U64`/`I64`, `F32`/`F64`, `bool`,
//!     `string` with `size` bytes, and `enum` references)
//!   - `limit.low` / `limit.high` (`yellow`, `orange`, `red`) mapped to `<DefaultAlarm><StaticAlarmRanges>`

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::Path;

/// Source format supported by `xtce import --from <FORMAT>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum SourceFormat {
    /// OpenC3 COSMOS telemetry definition text format (`cmd_tlm/*.txt`).
    Cosmos,
    /// NASA F Prime (FPP/F') JSON telemetry dictionary format.
    Fprime,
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
        SourceFormat::Fprime => fprime_to_xtce(&source)?,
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

// ---------------------------------------------------------------------------
// NASA F Prime (FPP/F') JSON telemetry dictionary importer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct IntSpec {
    bits: u32,
    signed: bool,
}

#[derive(Clone, Debug)]
struct FprimeEnumDef {
    repr: IntSpec,
    constants: Vec<(String, i128)>,
}

#[derive(Clone, Debug)]
enum FprimeFieldType {
    Int(IntSpec),
    Float(u32),
    Bool,
    StringBytes(u32),
    Enum(FprimeEnumDef),
}

#[derive(Clone, Copy, Debug, Default)]
struct FprimeBandLimits {
    min: Option<f64>,
    max: Option<f64>,
}

impl FprimeBandLimits {
    fn is_empty(self) -> bool {
        self.min.is_none() && self.max.is_none()
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FprimeLimits {
    warning: FprimeBandLimits,
    distress: FprimeBandLimits,
    critical: FprimeBandLimits,
}

impl FprimeLimits {
    fn is_empty(self) -> bool {
        self.warning.is_empty() && self.distress.is_empty() && self.critical.is_empty()
    }
}

#[derive(Clone, Debug)]
struct FprimeChannel {
    id: u64,
    name: String,
    ty: FprimeFieldType,
    unit: Option<String>,
    annotation: Option<String>,
    limits: FprimeLimits,
}

/// Converts a NASA F Prime (FPP/F') JSON telemetry dictionary into an OMG XTCE 1.2 XML string.
///
/// # Errors
///
/// Returns a descriptive error if the input is not valid JSON, is missing `telemetryChannels`,
/// or contains an unsupported or malformed channel or enum type definition.
pub fn fprime_to_xtce(input: &str) -> Result<String, String> {
    let root: serde_json::Value =
        serde_json::from_str(input).map_err(|e| format!("invalid F Prime JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "F Prime dictionary root must be a JSON object".to_owned())?;

    let deployment_raw = obj
        .get("metadata")
        .and_then(|m| m.get("deploymentName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("FPrime_Deployment");
    let deployment_name = sanitize_xtce_name(deployment_raw);

    let enums = parse_fprime_enums(obj.get("typeDefinitions"))?;
    let channels = parse_fprime_channels(obj.get("telemetryChannels"), &enums)?;
    if channels.is_empty() {
        return Err("no telemetryChannels found in F Prime dictionary".to_owned());
    }

    Ok(emit_xtce_from_fprime(&deployment_name, &channels))
}

fn parse_fprime_enums(
    type_defs: Option<&serde_json::Value>,
) -> Result<BTreeMap<String, FprimeEnumDef>, String> {
    let mut enums = BTreeMap::new();
    let Some(list) = type_defs.and_then(serde_json::Value::as_array) else {
        return Ok(enums);
    };

    for (idx, def) in list.iter().enumerate() {
        if let Some((qname, enum_def)) = parse_fprime_enum_def(idx, def)? {
            enums.insert(qname, enum_def);
        }
    }

    Ok(enums)
}

fn parse_fprime_enum_def(
    idx: usize,
    def: &serde_json::Value,
) -> Result<Option<(String, FprimeEnumDef)>, String> {
    let kind = def
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !kind.eq_ignore_ascii_case("enum") {
        return Ok(None);
    }
    let qname = def
        .get("qualifiedName")
        .or_else(|| def.get("name"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("typeDefinitions[{idx}]: enum missing qualifiedName/name"))?;

    let repr = parse_fprime_enum_repr(def.get("representationType"), qname)?;
    let raw_consts = def
        .get("enumeratedConstants")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            format!("typeDefinitions[{idx}] ({qname}): enum missing enumeratedConstants array")
        })?;

    let mut constants = Vec::with_capacity(raw_consts.len());
    for (cidx, c) in raw_consts.iter().enumerate() {
        constants.push(parse_fprime_enum_constant(idx, qname, cidx, c)?);
    }

    Ok(Some((qname.to_owned(), FprimeEnumDef { repr, constants })))
}

fn parse_fprime_enum_constant(
    enum_idx: usize,
    qname: &str,
    cidx: usize,
    c: &serde_json::Value,
) -> Result<(String, i128), String> {
    let cname = c
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            format!(
                "typeDefinitions[{enum_idx}] ({qname}).enumeratedConstants[{cidx}] missing name"
            )
        })?;
    let cval = c.get("value").and_then(parse_json_i128).ok_or_else(|| {
        format!(
            "typeDefinitions[{enum_idx}] ({qname}).enumeratedConstants[{cidx}] ({cname}) missing integer value"
        )
    })?;
    Ok((cname.to_owned(), cval))
}

fn parse_fprime_enum_repr(
    repr_val: Option<&serde_json::Value>,
    enum_name: &str,
) -> Result<IntSpec, String> {
    let Some(val) = repr_val else {
        return Ok(IntSpec {
            bits: 8,
            signed: false,
        });
    };
    let type_name = val
        .as_str()
        .or_else(|| val.get("name").and_then(serde_json::Value::as_str))
        .ok_or_else(|| format!("enum {enum_name}: invalid representationType"))?;
    parse_int_spec(type_name)
        .ok_or_else(|| format!("enum {enum_name}: unsupported representationType {type_name:?}"))
}

fn parse_fprime_channels(
    channels_val: Option<&serde_json::Value>,
    enums: &BTreeMap<String, FprimeEnumDef>,
) -> Result<Vec<FprimeChannel>, String> {
    let list = channels_val
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "F Prime dictionary missing telemetryChannels array".to_owned())?;

    let mut channels = Vec::with_capacity(list.len());
    for (idx, ch) in list.iter().enumerate() {
        channels.push(parse_fprime_channel(idx, ch, enums)?);
    }

    Ok(channels)
}

fn parse_fprime_channel(
    idx: usize,
    ch: &serde_json::Value,
    enums: &BTreeMap<String, FprimeEnumDef>,
) -> Result<FprimeChannel, String> {
    let raw_name = ch
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("telemetryChannels[{idx}]: missing name"))?;
    let name = sanitize_xtce_name(raw_name);
    let id = ch
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(idx as u64);
    let type_obj = ch
        .get("type")
        .ok_or_else(|| format!("telemetryChannels[{idx}] ({raw_name}): missing type"))?;
    let ty = parse_fprime_field_type(type_obj, raw_name, enums)?;
    let unit = ch.get("units").and_then(parse_fprime_units);
    let annotation = ch
        .get("annotation")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let limits = parse_fprime_limits(ch.get("limit"));

    Ok(FprimeChannel {
        id,
        name,
        ty,
        unit,
        annotation,
        limits,
    })
}

fn parse_fprime_field_type(
    type_obj: &serde_json::Value,
    channel_name: &str,
    enums: &BTreeMap<String, FprimeEnumDef>,
) -> Result<FprimeFieldType, String> {
    let kind = type_obj
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = type_obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    match kind.as_str() {
        "integer" => parse_int_spec(name)
            .map(FprimeFieldType::Int)
            .ok_or_else(|| format!("channel {channel_name}: unsupported integer type {name:?}")),
        "float" => parse_float_bits(name)
            .map(FprimeFieldType::Float)
            .ok_or_else(|| format!("channel {channel_name}: unsupported float type {name:?}")),
        "bool" | "boolean" => Ok(FprimeFieldType::Bool),
        "string" => {
            let size = type_obj
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(32);
            if size == 0 {
                return Err(format!("channel {channel_name}: string size must be > 0"));
            }
            let size_u32 = u32::try_from(size)
                .map_err(|_| format!("channel {channel_name}: string size {size} too large"))?;
            Ok(FprimeFieldType::StringBytes(size_u32))
        }
        "enum" | "qualifiedidentifier" => {
            let def = resolve_fprime_enum(name, enums).ok_or_else(|| {
                format!("channel {channel_name}: enum type {name:?} not found in typeDefinitions")
            })?;
            Ok(FprimeFieldType::Enum(def.clone()))
        }
        _ => {
            if let Some(int_spec) = parse_int_spec(name) {
                Ok(FprimeFieldType::Int(int_spec))
            } else if let Some(bits) = parse_float_bits(name) {
                Ok(FprimeFieldType::Float(bits))
            } else if name.eq_ignore_ascii_case("bool") {
                Ok(FprimeFieldType::Bool)
            } else if let Some(def) = resolve_fprime_enum(name, enums) {
                Ok(FprimeFieldType::Enum(def.clone()))
            } else {
                Err(format!(
                    "channel {channel_name}: unsupported F Prime type kind={kind:?} name={name:?}"
                ))
            }
        }
    }
}

fn resolve_fprime_enum<'a>(
    name: &str,
    enums: &'a BTreeMap<String, FprimeEnumDef>,
) -> Option<&'a FprimeEnumDef> {
    if let Some(def) = enums.get(name) {
        return Some(def);
    }
    let suffix = format!(".{name}");
    enums
        .iter()
        .find(|(qname, _)| qname.ends_with(&suffix))
        .map(|(_, def)| def)
}

fn parse_int_spec(name: &str) -> Option<IntSpec> {
    match name {
        "U8" => Some(IntSpec {
            bits: 8,
            signed: false,
        }),
        "I8" => Some(IntSpec {
            bits: 8,
            signed: true,
        }),
        "U16" => Some(IntSpec {
            bits: 16,
            signed: false,
        }),
        "I16" => Some(IntSpec {
            bits: 16,
            signed: true,
        }),
        "U32" => Some(IntSpec {
            bits: 32,
            signed: false,
        }),
        "I32" => Some(IntSpec {
            bits: 32,
            signed: true,
        }),
        "U64" => Some(IntSpec {
            bits: 64,
            signed: false,
        }),
        "I64" => Some(IntSpec {
            bits: 64,
            signed: true,
        }),
        _ => None,
    }
}

fn parse_float_bits(name: &str) -> Option<u32> {
    match name {
        "F32" => Some(32),
        "F64" => Some(64),
        _ => None,
    }
}

fn parse_json_i128(val: &serde_json::Value) -> Option<i128> {
    if let Some(i) = val.as_i64() {
        Some(i128::from(i))
    } else {
        val.as_u64().map(i128::from)
    }
}

fn parse_fprime_units(val: &serde_json::Value) -> Option<String> {
    let raw = val
        .as_str()
        .or_else(|| val.get("abbreviation").and_then(serde_json::Value::as_str))
        .or_else(|| val.get("name").and_then(serde_json::Value::as_str))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn parse_fprime_limits(limit_val: Option<&serde_json::Value>) -> FprimeLimits {
    let mut limits = FprimeLimits::default();
    let Some(obj) = limit_val.and_then(serde_json::Value::as_object) else {
        return limits;
    };

    if let Some(low) = obj.get("low").and_then(serde_json::Value::as_object) {
        limits.warning.min = low.get("yellow").and_then(serde_json::Value::as_f64);
        limits.distress.min = low.get("orange").and_then(serde_json::Value::as_f64);
        limits.critical.min = low.get("red").and_then(serde_json::Value::as_f64);
    }
    if let Some(high) = obj.get("high").and_then(serde_json::Value::as_object) {
        limits.warning.max = high.get("yellow").and_then(serde_json::Value::as_f64);
        limits.distress.max = high.get("orange").and_then(serde_json::Value::as_f64);
        limits.critical.max = high.get("red").and_then(serde_json::Value::as_f64);
    }

    limits
}

fn sanitize_xtce_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "Unnamed".to_owned()
    } else {
        out
    }
}

fn emit_xtce_from_fprime(deployment_name: &str, channels: &[FprimeChannel]) -> String {
    let has_base = channels.len() > 1;
    let base_name = format!("{deployment_name}_BasePacket");

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = write!(
        out,
        "<xtce:SpaceSystem xmlns:xtce=\"http://www.omg.org/spec/XTCE/20180204\" name=\""
    );
    push_xml_escaped(&mut out, deployment_name);
    let _ = writeln!(out, "\">");
    let _ = writeln!(out, "  <xtce:TelemetryMetaData>");

    // 1. ParameterTypeSet
    let _ = writeln!(out, "    <xtce:ParameterTypeSet>");
    if has_base {
        let _ = writeln!(
            out,
            "      <xtce:IntegerParameterType name=\"PKT_ID_Type\" signed=\"false\">"
        );
        let _ = writeln!(
            out,
            "        <xtce:IntegerDataEncoding sizeInBits=\"16\" encoding=\"unsigned\" byteOrder=\"mostSignificantByteFirst\"/>"
        );
        let _ = writeln!(out, "      </xtce:IntegerParameterType>");
    }
    let mut type_name = String::with_capacity(64);
    for ch in channels {
        type_name.clear();
        type_name.push_str(&ch.name);
        type_name.push_str("_Type");
        append_fprime_parameter_type_xml(&mut out, ch, &type_name);
    }
    let _ = writeln!(out, "    </xtce:ParameterTypeSet>");

    // 2. ParameterSet
    let _ = writeln!(out, "    <xtce:ParameterSet>");
    if has_base {
        let _ = writeln!(
            out,
            "      <xtce:Parameter name=\"PKT_ID\" parameterTypeRef=\"PKT_ID_Type\"/>"
        );
    }
    for ch in channels {
        type_name.clear();
        type_name.push_str(&ch.name);
        type_name.push_str("_Type");
        append_parameter_xml(&mut out, &ch.name, &type_name, ch.annotation.as_deref());
    }
    let _ = writeln!(out, "    </xtce:ParameterSet>");

    // 3. ContainerSet
    let _ = writeln!(out, "    <xtce:ContainerSet>");
    if has_base {
        let _ = write!(out, "      <xtce:SequenceContainer name=\"");
        push_xml_escaped(&mut out, &base_name);
        let _ = writeln!(out, "\" abstract=\"true\">");
        let _ = writeln!(out, "        <xtce:EntryList>");
        let _ = writeln!(
            out,
            "          <xtce:ParameterRefEntry parameterRef=\"PKT_ID\"/>"
        );
        let _ = writeln!(out, "        </xtce:EntryList>");
        let _ = writeln!(out, "      </xtce:SequenceContainer>");
    }

    for ch in channels {
        let _ = write!(out, "      <xtce:SequenceContainer name=\"");
        push_xml_escaped(&mut out, &ch.name);
        let _ = write!(out, "_Packet");
        if let Some(desc) = ch.annotation.as_deref() {
            let _ = write!(out, "\" shortDescription=\"");
            push_xml_escaped(&mut out, desc);
        }
        let _ = writeln!(out, "\">");
        if has_base {
            let _ = write!(out, "        <xtce:BaseContainer containerRef=\"");
            push_xml_escaped(&mut out, &base_name);
            let _ = writeln!(out, "\">");
            let _ = writeln!(out, "          <xtce:RestrictionCriteria>");
            let _ = writeln!(
                out,
                "            <xtce:Comparison parameterRef=\"PKT_ID\" value=\"{}\" useCalibratedValue=\"false\"/>",
                ch.id
            );
            let _ = writeln!(out, "          </xtce:RestrictionCriteria>");
            let _ = writeln!(out, "        </xtce:BaseContainer>");
        }
        let _ = writeln!(out, "        <xtce:EntryList>");
        append_entry_xml(&mut out, &ch.name, None);
        let _ = writeln!(out, "        </xtce:EntryList>");
        let _ = writeln!(out, "      </xtce:SequenceContainer>");
    }

    let _ = writeln!(out, "    </xtce:ContainerSet>");
    let _ = writeln!(out, "  </xtce:TelemetryMetaData>");
    let _ = writeln!(out, "</xtce:SpaceSystem>");
    out
}

fn append_fprime_parameter_type_xml(out: &mut String, ch: &FprimeChannel, type_name: &str) {
    match &ch.ty {
        FprimeFieldType::Int(spec) => {
            let signed = if spec.signed { "true" } else { "false" };
            let coding = if spec.signed {
                "twosComplement"
            } else {
                "unsigned"
            };
            let _ = write!(out, "      <xtce:IntegerParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\" signed=\"{signed}\">");
            append_units_xml(out, ch.unit.as_deref());
            let _ = writeln!(
                out,
                "        <xtce:IntegerDataEncoding sizeInBits=\"{}\" encoding=\"{coding}\" byteOrder=\"mostSignificantByteFirst\"/>",
                spec.bits
            );
            append_fprime_limits_xml(out, &ch.limits);
            let _ = writeln!(out, "      </xtce:IntegerParameterType>");
        }
        FprimeFieldType::Float(bits) => {
            let _ = write!(out, "      <xtce:FloatParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\" sizeInBits=\"{bits}\">");
            append_units_xml(out, ch.unit.as_deref());
            let _ = writeln!(
                out,
                "        <xtce:FloatDataEncoding sizeInBits=\"{bits}\" encoding=\"IEEE754_1985\" byteOrder=\"mostSignificantByteFirst\"/>"
            );
            append_fprime_limits_xml(out, &ch.limits);
            let _ = writeln!(out, "      </xtce:FloatParameterType>");
        }
        FprimeFieldType::Bool => {
            let _ = write!(out, "      <xtce:BooleanParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\" zeroStringValue=\"false\" oneStringValue=\"true\">");
            append_units_xml(out, ch.unit.as_deref());
            let _ = writeln!(
                out,
                "        <xtce:IntegerDataEncoding sizeInBits=\"8\" encoding=\"unsigned\" byteOrder=\"mostSignificantByteFirst\"/>"
            );
            let _ = writeln!(out, "      </xtce:BooleanParameterType>");
        }
        FprimeFieldType::StringBytes(size_bytes) => {
            let bits = size_bytes.saturating_mul(8);
            let _ = write!(out, "      <xtce:StringParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\">");
            append_units_xml(out, ch.unit.as_deref());
            let _ = writeln!(out, "        <xtce:StringDataEncoding encoding=\"UTF-8\">");
            let _ = writeln!(
                out,
                "          <xtce:SizeInBits><xtce:Fixed><xtce:FixedValue>{bits}</xtce:FixedValue></xtce:Fixed></xtce:SizeInBits>"
            );
            let _ = writeln!(out, "        </xtce:StringDataEncoding>");
            let _ = writeln!(out, "      </xtce:StringParameterType>");
        }
        FprimeFieldType::Enum(def) => {
            let coding = if def.repr.signed {
                "twosComplement"
            } else {
                "unsigned"
            };
            let _ = write!(out, "      <xtce:EnumeratedParameterType name=\"");
            push_xml_escaped(out, type_name);
            let _ = writeln!(out, "\">");
            append_units_xml(out, ch.unit.as_deref());
            let _ = writeln!(
                out,
                "        <xtce:IntegerDataEncoding sizeInBits=\"{}\" encoding=\"{coding}\" byteOrder=\"mostSignificantByteFirst\"/>",
                def.repr.bits
            );
            let _ = writeln!(out, "        <xtce:EnumerationList>");
            for (label, val) in &def.constants {
                let _ = write!(out, "          <xtce:Enumeration value=\"{val}\" label=\"");
                push_xml_escaped(out, label);
                let _ = writeln!(out, "\"/>");
            }
            let _ = writeln!(out, "        </xtce:EnumerationList>");
            let _ = writeln!(out, "      </xtce:EnumeratedParameterType>");
        }
    }
}

fn append_fprime_limits_xml(out: &mut String, limits: &FprimeLimits) {
    if limits.is_empty() {
        return;
    }
    let _ = writeln!(out, "        <xtce:DefaultAlarm>");
    let _ = writeln!(out, "          <xtce:StaticAlarmRanges>");
    append_fprime_band_xml(out, "WarningRange", limits.warning);
    append_fprime_band_xml(out, "DistressRange", limits.distress);
    append_fprime_band_xml(out, "CriticalRange", limits.critical);
    let _ = writeln!(out, "          </xtce:StaticAlarmRanges>");
    let _ = writeln!(out, "        </xtce:DefaultAlarm>");
}

fn append_fprime_band_xml(out: &mut String, tag: &str, band: FprimeBandLimits) {
    if band.is_empty() {
        return;
    }
    let _ = write!(out, "            <xtce:{tag}");
    if let Some(min) = band.min {
        let _ = write!(out, " minInclusive=\"{min}\"");
    }
    if let Some(max) = band.max {
        let _ = write!(out, " maxInclusive=\"{max}\"");
    }
    let _ = writeln!(out, "/>");
}

#[cfg(test)]
mod tests {
    use xtce_decode::{AlarmLevel, Decoder};
    use xtce_model::XtceDb;

    use super::{cosmos_to_xtce, fprime_to_xtce};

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

    const SAMPLE_FPRIME: &str = r#"{
  "metadata": {
    "deploymentName": "Ref.CubeSat"
  },
  "typeDefinitions": [
    {
      "kind": "enum",
      "qualifiedName": "Ref.SpacecraftMode",
      "representationType": { "kind": "integer", "name": "U8" },
      "enumeratedConstants": [
        { "name": "SAFE", "value": 0 },
        { "name": "NOMINAL", "value": 1 },
        { "name": "SCIENCE", "value": 2 }
      ]
    }
  ],
  "telemetryChannels": [
    {
      "id": 100,
      "name": "EPS.BusVoltage",
      "type": { "kind": "float", "name": "F32" },
      "units": "V",
      "annotation": "Main power bus voltage",
      "limit": {
        "low": { "yellow": 24.5, "red": 22.0 },
        "high": { "yellow": 30.5, "red": 32.0 }
      }
    },
    {
      "id": 101,
      "name": "CDH.Mode",
      "type": { "kind": "enum", "name": "Ref.SpacecraftMode" },
      "annotation": "Active flight software mode"
    },
    {
      "id": 102,
      "name": "CDH.Uptime",
      "type": { "kind": "integer", "name": "U32" },
      "units": "s"
    },
    {
      "id": 103,
      "name": "CDH.WatchdogOk",
      "type": { "kind": "bool", "name": "bool" }
    },
    {
      "id": 104,
      "name": "CDH.Banner",
      "type": { "kind": "string", "name": "string", "size": 8 }
    }
  ]
}"#;

    #[test]
    fn imports_fprime_json_to_valid_xtce_and_decodes_packets_with_alarms() {
        let xml = fprime_to_xtce(SAMPLE_FPRIME).expect("converts F Prime JSON to XTCE");
        let db = XtceDb::from_xml(&xml).expect("F Prime XTCE loads cleanly");
        assert!(db.unsupported().is_empty(), "{:?}", db.unsupported());

        let decoder = Decoder::new(&db).expect("builds decoder");

        // EPS.BusVoltage = 23.0 V -> Warning (below 24.5, above 22.0).
        let mut warn_pkt = Vec::from(100u16.to_be_bytes());
        warn_pkt.extend_from_slice(&23.0_f32.to_be_bytes());
        let decoded_warn = decoder.decode(&warn_pkt).expect("decodes warning voltage");
        assert_eq!(
            db.name(
                db.container(decoded_warn.container())
                    .expect("container")
                    .name
            ),
            "EPS_BusVoltage_Packet"
        );
        let v_warn = decoded_warn
            .get_by_name("EPS_BusVoltage")
            .expect("EPS_BusVoltage");
        assert!((v_warn.eng.as_f64().expect("f64") - 23.0).abs() < 1e-6);
        assert_eq!(v_warn.alarm_level(&db), AlarmLevel::Warning);

        // EPS.BusVoltage = 33.5 V -> Critical (above 32.0).
        let mut crit_pkt = Vec::from(100u16.to_be_bytes());
        crit_pkt.extend_from_slice(&33.5_f32.to_be_bytes());
        let decoded_crit = decoder.decode(&crit_pkt).expect("decodes critical voltage");
        let v_crit = decoded_crit
            .get_by_name("EPS_BusVoltage")
            .expect("EPS_BusVoltage");
        assert_eq!(v_crit.alarm_level(&db), AlarmLevel::Critical);

        // CDH.Mode = 2 -> "SCIENCE".
        let mode_pkt = [0x00, 101, 2];
        let decoded_mode = decoder.decode(&mode_pkt).expect("decodes enum mode");
        assert_eq!(
            decoded_mode
                .get_by_name("CDH_Mode")
                .expect("CDH_Mode")
                .eng
                .as_str(),
            Some("SCIENCE")
        );

        // CDH.Uptime = 4242.
        let mut uptime_pkt = Vec::from(102u16.to_be_bytes());
        uptime_pkt.extend_from_slice(&4242u32.to_be_bytes());
        let decoded_uptime = decoder.decode(&uptime_pkt).expect("decodes uptime");
        assert_eq!(
            decoded_uptime
                .get_by_name("CDH_Uptime")
                .expect("CDH_Uptime")
                .eng
                .as_f64(),
            Some(4242.0)
        );

        // CDH.WatchdogOk = true.
        let bool_pkt = [0x00, 103, 1];
        let decoded_bool = decoder.decode(&bool_pkt).expect("decodes bool");
        assert_eq!(
            decoded_bool
                .get_by_name("CDH_WatchdogOk")
                .expect("CDH_WatchdogOk")
                .eng
                .to_string(),
            "true"
        );

        // CDH.Banner = "FPRIME!\0" (8 bytes).
        let mut str_pkt = Vec::from(104u16.to_be_bytes());
        str_pkt.extend_from_slice(b"FPRIME!\0");
        let decoded_str = decoder.decode(&str_pkt).expect("decodes string");
        assert_eq!(
            decoded_str
                .get_by_name("CDH_Banner")
                .expect("CDH_Banner")
                .eng
                .as_str(),
            Some("FPRIME!\0")
        );
    }

    #[test]
    fn imports_single_channel_fprime_without_base_container() {
        const SINGLE: &str = r#"{
  "metadata": { "deploymentName": "Single" },
  "telemetryChannels": [
    {
      "name": "TempC",
      "type": { "kind": "integer", "name": "I16" },
      "units": "C",
      "limit": { "high": { "yellow": 40, "red": 55 } }
    }
  ]
}"#;
        let xml = fprime_to_xtce(SINGLE).expect("converts single-channel F Prime JSON");
        assert!(!xml.contains("BasePacket"));
        let db = XtceDb::from_xml(&xml).expect("loads cleanly");
        assert!(db.unsupported().is_empty(), "{:?}", db.unsupported());

        let decoder = Decoder::new(&db).expect("builds decoder");
        let raw = 45i16.to_be_bytes();
        let pkt = decoder.decode(&raw).expect("decodes single channel");
        let temp = pkt.get_by_name("TempC").expect("TempC");
        assert_eq!(temp.eng.as_f64(), Some(45.0));
        assert_eq!(temp.alarm_level(&db), AlarmLevel::Warning);
    }
}
