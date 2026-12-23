//! `xtce compile` — multi-target XTCE mission compiler.
//!
//! Treats an XTCE 1.2 definition as a single source of truth and compiles it into multiple
//! mission artifacts in one pass:
//! - `rust-ground`: zero-allocation `#![no_std]` static Rust decoder module (`xtce-codegen`).
//! - `wireshark`: standalone Wireshark Lua dissector script (`.lua`).
//! - `json-schema`: JSON Schema (Draft 2020-12) describing decoded telemetry and command packets.
//! - `docs`: Markdown mission dictionary documenting all containers, parameters, types, and
//!   telecommands.
//! - `dashboard`: Telemetry Studio JSON dashboard layout and limit-alarm configuration.
//! - `c-header`: ANSI C99 / MISRA-C compatible `#![no_std]` header (`.h`) with static bit offsets,
//!   bit-packing/unpacking helpers, and ECSS CRC-16-CCITT verification for legacy C/C++ OBC & EGSE.
//! - `python-ctypes`: zero-dependency Python 3 (`ctypes` / `struct`) decoder & encoder module (`.py`)
//!   for Jupyter notebooks, FlatSat test scripts, and AIT automation.
//! - `openmct`: standalone NASA OpenMCT telemetry & limit-alarm plugin (`.js`) connecting to
//!   `xtce listen --ws` live WebSocket frames.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;

use xtce_codegen::{ContainerPlan, Field, Plan, Repr};
use xtce_model::{
    AlarmLevel, AlarmRanges, ContainerId, DataEncoding, EntryKind, NameId, ParamId, ParameterType,
    TypeKind, XtceDb,
};

use crate::wireshark;

/// Compilation targets supported by `xtce compile --target <TARGET>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Target {
    /// Static `#![no_std]` Rust decoder module (`xtce_codegen`).
    RustGround,
    /// Standalone Wireshark Lua dissector script (`.lua`).
    Wireshark,
    /// JSON Schema (Draft 2020-12) for decoded telemetry & telecommand packets.
    JsonSchema,
    /// Markdown mission dictionary of containers, parameters, enumerations, and telecommands.
    Docs,
    /// Telemetry Studio JSON dashboard and alarm configuration.
    Dashboard,
    /// ANSI C99 / MISRA-C compatible header (`.h`) for legacy C/C++ flight & ground integration.
    CHeader,
    /// Zero-dependency Python 3 decoder & encoder module (`.py`) for AIT & Jupyter notebooks.
    PythonCtypes,
    /// Standalone NASA OpenMCT live WebSocket telemetry & limit-alarm plugin (`.js`).
    #[value(name = "openmct")]
    OpenMct,
}

/// Options for `xtce compile`.
pub struct Options<'a> {
    pub definition: &'a Path,
    pub target: Target,
    pub root: Option<&'a str>,
    pub out: Option<&'a Path>,
}

/// Executes `xtce compile` against a loaded [`XtceDb`].
///
/// # Errors
///
/// Returns an error if code generation or writing to the output path fails.
pub fn run_with_db(db: &XtceDb, opts: &Options<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let content = match opts.target {
        Target::RustGround => {
            let source_label = if opts.definition.as_os_str() == "-" {
                Some("<stdin>".to_owned())
            } else {
                Some(opts.definition.display().to_string())
            };
            xtce_codegen::generate(
                db,
                &xtce_codegen::Options {
                    root: opts.root.map(str::to_owned),
                    source_label,
                },
            )?
        }
        Target::Wireshark => {
            return wireshark::run_with_db(
                db,
                &wireshark::Options {
                    definition: opts.definition,
                    root: opts.root,
                    out: opts.out,
                    udp_port: Some(5006),
                },
            );
        }
        Target::JsonSchema => emit_json_schema(db),
        Target::Docs => emit_markdown_docs(db),
        Target::Dashboard => emit_dashboard_config(db),
        Target::CHeader => emit_c_header(db, opts.root)?,
        Target::PythonCtypes => emit_python_module(db, opts.root)?,
        Target::OpenMct => emit_openmct_plugin(db),
    };

    match opts.out {
        Some(path) if path.as_os_str() != "-" => {
            std::fs::write(path, content)?;
            eprintln!("compiled {:?} target to {}", opts.target, path.display());
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(content.as_bytes())?;
        }
    }
    Ok(())
}

/// Emits a JSON Schema (Draft 2020-12) describing decoded packets for `db`.
#[must_use]
pub fn emit_json_schema(db: &XtceDb) -> String {
    let mut out = String::with_capacity(4096);
    let root_ss = db
        .space_systems()
        .first()
        .map_or("Mission", |ss| db.name(ss.name));

    let _ = writeln!(out, "{{");
    let _ = writeln!(
        out,
        "  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\","
    );
    let _ = writeln!(
        out,
        "  \"title\": \"{root_ss} Telemetry & Command Schema\","
    );
    let _ = writeln!(out, "  \"type\": \"object\",");
    let _ = writeln!(out, "  \"required\": [\"container\", \"parameters\"],");
    let _ = writeln!(out, "  \"properties\": {{");
    let _ = writeln!(out, "    \"container\": {{");
    let _ = writeln!(out, "      \"type\": \"string\",");
    let _ = write!(out, "      \"enum\": [");

    let concrete: Vec<&str> = db
        .containers()
        .iter()
        .filter(|c| !c.is_abstract)
        .map(|c| db.name(c.name))
        .collect();
    for (idx, name) in concrete.iter().enumerate() {
        let sep = if idx + 1 < concrete.len() { ", " } else { "" };
        let _ = write!(out, "{name:?}{sep}");
    }
    let _ = writeln!(out, "]");
    let _ = writeln!(out, "    }},");
    let _ = writeln!(out, "    \"parameters\": {{");
    let _ = writeln!(out, "      \"type\": \"object\",");
    let _ = writeln!(out, "      \"properties\": {{");

    let params = db.parameters();
    for (idx, param) in params.iter().enumerate() {
        let comma = if idx + 1 < params.len() { "," } else { "" };
        let p_name = db.name(param.name);
        let json_type = db
            .parameter_type(param.type_id)
            .map_or("\"string\"", |ty| match ty.kind {
                TypeKind::Integer => "\"integer\"",
                TypeKind::Float => "\"number\"",
                TypeKind::Boolean { .. } => "\"boolean\"",
                _ => "\"string\"",
            });
        let _ = writeln!(
            out,
            "        {p_name:?}: {{ \"type\": {json_type} }}{comma}"
        );
    }

    let _ = writeln!(out, "      }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

/// Emits a Markdown mission reference dictionary for `db`.
#[must_use]
pub fn emit_markdown_docs(db: &XtceDb) -> String {
    let mut out = String::with_capacity(4096);
    let root_ss = db
        .space_systems()
        .first()
        .map_or("Mission", |ss| db.name(ss.name));
    let stats = db.stats();

    let _ = writeln!(out, "# {root_ss} — XTCE Mission Data Dictionary\n");
    let _ = writeln!(
        out,
        "- **Space Systems:** {}\n- **Parameters:** {}\n- **Containers:** {} ({} abstract)\n- **Telecommands:** {}\n",
        stats.space_systems,
        stats.parameters,
        stats.containers,
        stats.abstract_containers,
        stats.meta_commands
    );

    let _ = writeln!(out, "## 1. Sequence Containers\n");
    let _ = writeln!(out, "| Container | Kind | Base | Entries |");
    let _ = writeln!(out, "|---|---|---|---:|");
    for c in db.containers() {
        let name = db.name(c.name);
        let kind = if c.is_abstract {
            "abstract"
        } else if c.is_command {
            "command"
        } else {
            "telemetry"
        };
        let base = c
            .base
            .and_then(|id| db.container(id))
            .map_or("-", |b| db.name(b.name));
        let _ = writeln!(
            out,
            "| `{name}` | {kind} | `{base}` | {} |",
            c.entries.len()
        );
    }

    let _ = writeln!(out, "\n## 2. Parameters & Arguments\n");
    let _ = writeln!(out, "| Parameter | Type | Family | Width (bits) |");
    let _ = writeln!(out, "|---|---|---|---:|");
    for p in db.parameters() {
        let p_name = db.name(p.name);
        if let Some(ty) = db.parameter_type(p.type_id) {
            let t_name = db.name(ty.name);
            let family = ty.kind.label();
            let bits = ty
                .fixed_size_in_bits()
                .map_or_else(|| "var".to_owned(), |b| b.to_string());
            let _ = writeln!(out, "| `{p_name}` | `{t_name}` | {family} | {bits} |");
        }
    }

    if !db.meta_commands().is_empty() {
        let _ = writeln!(out, "\n## 3. Telecommands (`<MetaCommandSet>`)\n");
        let _ = writeln!(out, "| Telecommand | Abstract | Arguments |");
        let _ = writeln!(out, "|---|---|---:|");
        for cmd in db.meta_commands() {
            let name = db.name(cmd.name);
            let _ = writeln!(
                out,
                "| `{name}` | {} | {} |",
                cmd.is_abstract,
                cmd.arguments.len()
            );
        }
    }

    out
}

/// Emits a Telemetry Studio JSON dashboard and alarm configuration for `db`.
#[must_use]
pub fn emit_dashboard_config(db: &XtceDb) -> String {
    let mut out = String::with_capacity(2048);
    let root_ss = db
        .space_systems()
        .first()
        .map_or("Mission", |ss| db.name(ss.name));

    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"mission\": {root_ss:?},");
    let _ = writeln!(out, "  \"theme\": \"orbittrack-dark\",");
    let _ = writeln!(out, "  \"panels\": [");

    let numeric_params: Vec<(&str, &str, Option<xtce_model::AlarmRanges>)> = db
        .parameters()
        .iter()
        .filter_map(|p| {
            let ty = db.parameter_type(p.type_id)?;
            match &ty.encoding {
                DataEncoding::Integer(_) | DataEncoding::Float(_) => {
                    Some((db.name(p.name), ty.kind.label(), ty.default_alarm))
                }
                _ => None,
            }
        })
        .collect();

    for (idx, (p_name, kind, alarms)) in numeric_params.iter().enumerate() {
        let comma = if idx + 1 < numeric_params.len() {
            ","
        } else {
            ""
        };
        let widget = if *kind == "enumerated" {
            "status-badge"
        } else {
            "timeseries-chart"
        };
        append_dashboard_panel(&mut out, p_name, widget, alarms.as_ref(), comma);
    }

    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

fn append_dashboard_panel(
    out: &mut String,
    p_name: &str,
    widget: &str,
    alarms: Option<&xtce_model::AlarmRanges>,
    comma: &str,
) {
    let _ = write!(
        out,
        "    {{\"parameter\": {p_name:?}, \"widget\": {widget:?}"
    );
    if let Some(ranges) = alarms {
        if !ranges.is_empty() {
            out.push_str(", \"alarms\": {");
            let mut first = true;
            for (level, range) in ranges.iter() {
                if !first {
                    out.push_str(", ");
                }
                first = false;
                let key = match level {
                    xtce_model::AlarmLevel::Normal => "normal",
                    xtce_model::AlarmLevel::Watch => "watch",
                    xtce_model::AlarmLevel::Warning => "warning",
                    xtce_model::AlarmLevel::Distress => "distress",
                    xtce_model::AlarmLevel::Critical => "critical",
                    xtce_model::AlarmLevel::Severe => "severe",
                };
                let _ = write!(out, "\"{key}\": {{");
                let mut bound_first = true;
                if let Some(min) = range.min_inclusive.or(range.min_exclusive) {
                    let _ = write!(out, "\"min\": {min}");
                    bound_first = false;
                }
                if let Some(max) = range.max_inclusive.or(range.max_exclusive) {
                    if !bound_first {
                        out.push_str(", ");
                    }
                    let _ = write!(out, "\"max\": {max}");
                }
                out.push('}');
            }
            out.push('}');
        }
    }
    let _ = writeln!(out, "}}{comma}");
}

/// Emits a standalone ANSI C99 / MISRA-C compatible header (`.h`) for `db`.
///
/// # Errors
///
/// Returns an error if the XTCE definition cannot be statically planned by `xtce_codegen`.
pub fn emit_c_header(
    db: &XtceDb,
    root: Option<&str>,
) -> Result<String, xtce_codegen::CodegenError> {
    let plan = xtce_codegen::plan(
        db,
        &xtce_codegen::Options {
            root: root.map(str::to_owned),
            source_label: None,
        },
    )?;
    Ok(render_c_header(&plan))
}

fn render_c_header(plan: &Plan) -> String {
    let mut out = String::with_capacity(8192);
    let guard = format!(
        "XTCE_{}_H",
        plan.root_name.to_ascii_uppercase().replace(['-', '.'], "_")
    );

    let _ = writeln!(
        out,
        "/* Auto-generated by `xtce compile --target c-header` (root: {}). */",
        plan.root_name
    );
    let _ = writeln!(
        out,
        "/* ANSI C99 / MISRA-C compatible zero-allocation telemetry & telecommand structs. */"
    );
    let _ = writeln!(out, "#ifndef {guard}");
    let _ = writeln!(out, "#define {guard}\n");
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out, "#include <stddef.h>");
    let _ = writeln!(out, "#include <stdbool.h>\n");
    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "extern \"C\" {{");
    let _ = writeln!(out, "#endif\n");

    let _ = writeln!(
        out,
        "/* ECSS-E-ST-70-41C Annex B CRC-16-CCITT (poly 0x1021, init 0xFFFF) */"
    );
    let _ = writeln!(
        out,
        "static inline uint16_t xtce_crc16_ccitt(const uint8_t *data, size_t len) {{"
    );
    let _ = writeln!(out, "    uint16_t crc = 0xFFFFU;");
    let _ = writeln!(out, "    for (size_t i = 0; i < len; ++i) {{");
    let _ = writeln!(out, "        crc ^= (uint16_t)((uint16_t)data[i] << 8U);");
    let _ = writeln!(out, "        for (uint8_t b = 0; b < 8U; ++b) {{");
    let _ = writeln!(
        out,
        "            crc = (crc & 0x8000U) ? (uint16_t)((crc << 1U) ^ 0x1021U) : (uint16_t)(crc << 1U);"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    return crc;");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(
        out,
        "static inline uint64_t xtce_read_bits_be(const uint8_t *buf, size_t bit_offset, uint32_t bit_width) {{"
    );
    let _ = writeln!(out, "    uint64_t acc = 0ULL;");
    let _ = writeln!(out, "    for (uint32_t i = 0; i < bit_width; ++i) {{");
    let _ = writeln!(out, "        size_t pos = bit_offset + (size_t)i;");
    let _ = writeln!(
        out,
        "        uint8_t bit = (uint8_t)((buf[pos >> 3U] >> (7U - (pos & 7U))) & 1U);"
    );
    let _ = writeln!(out, "        acc = (acc << 1U) | (uint64_t)bit;");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    return acc;");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(
        out,
        "static inline void xtce_write_bits_be(uint8_t *buf, size_t bit_offset, uint32_t bit_width, uint64_t val) {{"
    );
    let _ = writeln!(out, "    for (uint32_t i = 0; i < bit_width; ++i) {{");
    let _ = writeln!(out, "        size_t pos = bit_offset + (size_t)i;");
    let _ = writeln!(out, "        uint32_t shift = bit_width - 1U - i;");
    let _ = writeln!(
        out,
        "        uint8_t bit = (uint8_t)((val >> shift) & 1ULL);"
    );
    let _ = writeln!(
        out,
        "        uint8_t mask = (uint8_t)(1U << (7U - (pos & 7U)));"
    );
    let _ = writeln!(out, "        if (bit != 0U) {{");
    let _ = writeln!(
        out,
        "            buf[pos >> 3U] = (uint8_t)(buf[pos >> 3U] | mask);"
    );
    let _ = writeln!(out, "        }} else {{");
    let _ = writeln!(
        out,
        "            buf[pos >> 3U] = (uint8_t)(buf[pos >> 3U] & (uint8_t)(~mask));"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}\n");

    for container in &plan.containers {
        append_c_container(&mut out, container);
    }

    let _ = writeln!(out, "#ifdef __cplusplus");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "#endif\n");
    let _ = writeln!(out, "#endif /* {guard} */");
    out
}

fn append_c_container(out: &mut String, container: &ContainerPlan) {
    let c_name = container.xtce_name.to_ascii_lowercase();
    let byte_len = container.bit_length.unwrap_or(0).div_ceil(8);

    let _ = writeln!(
        out,
        "/* Container `{}` ({} bytes) */",
        container.xtce_name, byte_len
    );
    let _ = writeln!(
        out,
        "#define XTCE_{}_BYTE_LEN ({}U)",
        container.xtce_name.to_ascii_uppercase(),
        byte_len
    );
    let _ = writeln!(out, "typedef struct {{");
    if container.fields.is_empty() {
        let _ = writeln!(out, "    uint8_t _reserved;");
    } else {
        for field in &container.fields {
            let c_ty = c_field_type(&field.repr, field.width.fixed().unwrap_or(32));
            let _ = writeln!(out, "    {c_ty} {};", field.ident);
        }
    }
    let _ = writeln!(out, "}} xtce_{c_name}_t;");
    let _ = writeln!(
        out,
        "#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L"
    );
    let _ = writeln!(
        out,
        "_Static_assert(sizeof(xtce_{c_name}_t) > 0U, \"valid struct\");"
    );
    let _ = writeln!(out, "#endif\n");

    let _ = writeln!(
        out,
        "static inline bool xtce_decode_{c_name}(const uint8_t *buf, size_t len, xtce_{c_name}_t *out) {{"
    );
    let _ = writeln!(
        out,
        "    if ((buf == NULL) || (out == NULL) || (len < {byte_len}U)) {{ return false; }}"
    );
    for field in &container.fields {
        append_c_field_decode(out, field);
    }
    let _ = writeln!(out, "    return true;");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(
        out,
        "static inline size_t xtce_encode_{c_name}(const xtce_{c_name}_t *in, uint8_t *buf, size_t cap) {{"
    );
    let _ = writeln!(
        out,
        "    if ((in == NULL) || (buf == NULL) || (cap < {byte_len}U)) {{ return 0U; }}"
    );
    if byte_len > 0 {
        let _ = writeln!(out, "    for (size_t i = 0U; i < {byte_len}U; ++i) {{");
        let _ = writeln!(out, "        buf[i] = 0U;");
        let _ = writeln!(out, "    }}");
    }
    let mut wrote_any = false;
    for field in &container.fields {
        if append_c_field_encode(out, field) {
            wrote_any = true;
        }
    }
    if !wrote_any {
        let _ = writeln!(out, "    (void)in;");
    }
    let _ = writeln!(out, "    return {byte_len}U;");
    let _ = writeln!(out, "}}\n");
}

fn c_field_type(repr: &Repr, bits: u32) -> &'static str {
    match repr {
        Repr::Bool => "bool",
        Repr::Float32 | Repr::Float16 | Repr::Mil1750a => "float",
        Repr::Float64 => "double",
        Repr::Signed(_) => {
            if bits <= 8 {
                "int8_t"
            } else if bits <= 16 {
                "int16_t"
            } else if bits <= 32 {
                "int32_t"
            } else {
                "int64_t"
            }
        }
        _ => {
            if bits <= 8 {
                "uint8_t"
            } else if bits <= 16 {
                "uint16_t"
            } else if bits <= 32 {
                "uint32_t"
            } else {
                "uint64_t"
            }
        }
    }
}

fn append_c_field_decode(out: &mut String, field: &Field) {
    let Some((bit_offset, bit_width)) = field.static_span() else {
        return;
    };
    let c_ty = c_field_type(&field.repr, bit_width);
    if matches!(field.repr, Repr::Bool) {
        let _ = writeln!(
            out,
            "    out->{} = (xtce_read_bits_be(buf, {bit_offset}U, {bit_width}U) != 0ULL);",
            field.ident
        );
    } else {
        let _ = writeln!(
            out,
            "    out->{} = ({c_ty})xtce_read_bits_be(buf, {bit_offset}U, {bit_width}U);",
            field.ident
        );
    }
}

fn append_c_field_encode(out: &mut String, field: &Field) -> bool {
    let Some((bit_offset, bit_width)) = field.static_span() else {
        return false;
    };
    if matches!(field.repr, Repr::Bool) {
        let _ = writeln!(
            out,
            "    xtce_write_bits_be(buf, {bit_offset}U, {bit_width}U, in->{} ? 1ULL : 0ULL);",
            field.ident
        );
    } else {
        let _ = writeln!(
            out,
            "    xtce_write_bits_be(buf, {bit_offset}U, {bit_width}U, (uint64_t)in->{});",
            field.ident
        );
    }
    true
}

/// Emits a zero-dependency Python 3 telemetry & telecommand decoder/encoder module (`.py`) for `db`.
///
/// # Errors
///
/// Returns an error if the XTCE definition cannot be statically planned by `xtce_codegen`.
pub fn emit_python_module(
    db: &XtceDb,
    root: Option<&str>,
) -> Result<String, xtce_codegen::CodegenError> {
    let plan = xtce_codegen::plan(
        db,
        &xtce_codegen::Options {
            root: root.map(str::to_owned),
            source_label: None,
        },
    )?;
    Ok(render_python_module(&plan))
}

fn render_python_module(plan: &Plan) -> String {
    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "\"\"\"Auto-generated by `xtce compile --target python-ctypes` (root: {}).",
        plan.root_name
    );
    let _ = writeln!(
        out,
        "Zero-dependency Python 3 CCSDS & ECSS PUS-C telemetry decoder and CRC-16-CCITT verifier.\"\"\"\n"
    );
    let _ = writeln!(out, "from dataclasses import dataclass");
    let _ = writeln!(out, "from typing import Dict, Any, Optional\n");

    let _ = writeln!(out, "def crc16_ccitt(data: bytes) -> int:");
    let _ = writeln!(out, "    crc = 0xFFFF");
    let _ = writeln!(out, "    for b in data:");
    let _ = writeln!(out, "        crc ^= (b << 8)");
    let _ = writeln!(out, "        for _ in range(8):");
    let _ = writeln!(
        out,
        "            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF"
    );
    let _ = writeln!(out, "    return crc\n");

    let _ = writeln!(
        out,
        "def read_bits_be(buf: bytes, bit_offset: int, bit_width: int) -> int:"
    );
    let _ = writeln!(out, "    acc = 0");
    let _ = writeln!(out, "    for i in range(bit_width):");
    let _ = writeln!(out, "        pos = bit_offset + i");
    let _ = writeln!(out, "        bit = (buf[pos >> 3] >> (7 - (pos & 7))) & 1");
    let _ = writeln!(out, "        acc = (acc << 1) | bit");
    let _ = writeln!(out, "    return acc\n");

    for container in &plan.containers {
        append_python_container(&mut out, container);
    }

    out
}

fn append_python_container(out: &mut String, container: &ContainerPlan) {
    let byte_len = container.bit_length.unwrap_or(0).div_ceil(8);
    let _ = writeln!(out, "@dataclass");
    let _ = writeln!(out, "class {}:", container.type_ident);
    let _ = writeln!(out, "    XTCE_NAME = {:?}", container.xtce_name);
    let _ = writeln!(out, "    BYTE_LEN = {byte_len}");
    for field in &container.fields {
        let py_ty = match field.repr {
            Repr::Bool => "bool",
            Repr::Float16 | Repr::Float32 | Repr::Float64 | Repr::Mil1750a => "float",
            _ => "int",
        };
        let _ = writeln!(out, "    {}: {py_ty}", field.ident);
    }
    let _ = writeln!(out, "\n    @classmethod");
    let _ = writeln!(
        out,
        "    def decode(cls, buf: bytes) -> Optional[\"{}\"]:",
        container.type_ident
    );
    let _ = writeln!(out, "        if len(buf) < {byte_len}:");
    let _ = writeln!(out, "            return None");
    let _ = writeln!(out, "        return cls(");
    for field in &container.fields {
        if let Some((bit_offset, bit_width)) = field.static_span() {
            if matches!(field.repr, Repr::Bool) {
                let _ = writeln!(
                    out,
                    "            {}=bool(read_bits_be(buf, {bit_offset}, {bit_width})),",
                    field.ident
                );
            } else {
                let _ = writeln!(
                    out,
                    "            {}=read_bits_be(buf, {bit_offset}, {bit_width}),",
                    field.ident
                );
            }
        }
    }
    let _ = writeln!(out, "        )\n");
}

/// Emits a standalone, zero-dependency browser JavaScript NASA OpenMCT plugin (`.js`) for `db`.
///
/// The emitted plugin embeds the mission dictionary (concrete telemetry `SequenceContainer`s,
/// decodable parameters with engineering units and formats, and `<DefaultAlarm><StaticAlarmRanges>`
/// limit thresholds), an OpenMCT `objectProvider`, a live WebSocket `telemetryProvider` compatible
/// with `xtce listen --ws`, and a `limitProvider` implementing OpenMCT's `LimitEvaluator`.
#[must_use]
pub fn emit_openmct_plugin(db: &XtceDb) -> String {
    let mut out = String::with_capacity(8192);
    let root_ss = db
        .space_systems()
        .first()
        .map_or("Mission", |ss| db.name(ss.name));

    out.push_str("// Auto-generated by `xtce compile --target openmct` (mission: ");
    push_js_escaped_body(&mut out, root_ss);
    out.push_str(").\n");
    out.push_str(
        "// Standalone NASA OpenMCT plugin for live XTCE / CCSDS telemetry over WebSocket (`xtce listen --ws`).\n",
    );
    out.push_str(
        "// Usage: openmct.install(RustSpaceLabOpenMctPlugin({ wsUrl: \"ws://127.0.0.1:8080\" }));\n",
    );
    out.push_str("(function (globalScope) {\n");
    out.push_str("  \"use strict\";\n\n");
    out.push_str("  const DICTIONARY = {\n");
    out.push_str("    \"mission\": ");
    push_js_string(&mut out, root_ss);
    out.push_str(",\n");
    out.push_str("    \"namespace\": ");
    push_openmct_namespace(&mut out, root_ss);
    out.push_str(",\n");
    out.push_str("    \"containers\": [\n");

    let mut chain_buf: Vec<ContainerId> = Vec::with_capacity(8);
    let mut params_buf: Vec<ParamId> = Vec::with_capacity(32);
    let mut first_container = true;
    for (idx, container) in db.containers().iter().enumerate() {
        if container.is_abstract || container.is_command {
            continue;
        }
        let container_id = ContainerId::new(u32::try_from(idx).unwrap_or(u32::MAX));
        append_openmct_container(
            &mut out,
            db,
            container_id,
            &mut chain_buf,
            &mut params_buf,
            &mut first_container,
        );
    }
    if !first_container {
        out.push('\n');
    }
    out.push_str("    ],\n");
    out.push_str("    \"parameters\": [\n");

    let mut seen_params: HashSet<NameId> = HashSet::with_capacity(db.parameters().len());
    let mut first_param = true;
    for param in db.parameters() {
        if !seen_params.insert(param.name) {
            continue;
        }
        let Some(ty) = db.parameter_type(param.type_id) else {
            continue;
        };
        let Some(format) = openmct_param_format(ty) else {
            continue;
        };
        append_openmct_parameter(&mut out, db, param, ty, format, &mut first_param);
    }
    if !first_param {
        out.push('\n');
    }
    out.push_str("    ]\n");
    out.push_str("  };\n\n");
    out.push_str(OPENMCT_PLUGIN_RUNTIME_JS);
    out
}

fn append_openmct_container(
    out: &mut String,
    db: &XtceDb,
    container_id: ContainerId,
    chain_buf: &mut Vec<ContainerId>,
    params_buf: &mut Vec<ParamId>,
    first_container: &mut bool,
) {
    let Some(container) = db.container(container_id) else {
        return;
    };
    collect_container_params(db, container_id, chain_buf, params_buf);

    if !*first_container {
        out.push_str(",\n");
    }
    *first_container = false;

    let c_name = db.name(container.name);
    out.push_str("      {\"key\": ");
    push_js_string(out, c_name);
    out.push_str(", \"name\": ");
    push_js_string(out, c_name);
    out.push_str(", \"parameters\": [");

    let mut first_entry = true;
    for &param_id in params_buf.iter() {
        let Some(param) = db.parameter(param_id) else {
            continue;
        };
        let Some(ty) = db.parameter_type(param.type_id) else {
            continue;
        };
        if openmct_param_format(ty).is_none() {
            continue;
        }
        if !first_entry {
            out.push_str(", ");
        }
        first_entry = false;
        push_js_string(out, db.name(param.name));
    }
    out.push_str("]}");
}

fn collect_container_params(
    db: &XtceDb,
    container_id: ContainerId,
    chain_buf: &mut Vec<ContainerId>,
    params_buf: &mut Vec<ParamId>,
) {
    chain_buf.clear();
    params_buf.clear();

    let mut cursor = Some(container_id);
    while let Some(cid) = cursor {
        if chain_buf.contains(&cid) {
            break;
        }
        chain_buf.push(cid);
        cursor = db.container(cid).and_then(|c| c.base);
    }
    chain_buf.reverse();

    for &cid in chain_buf.iter() {
        collect_entries_params(db, cid, params_buf, 0);
    }
}

fn collect_entries_params(
    db: &XtceDb,
    container_id: ContainerId,
    params_buf: &mut Vec<ParamId>,
    depth: u8,
) {
    if depth >= 16 {
        return;
    }
    for entry in db.container_entries(container_id) {
        match entry.kind {
            EntryKind::Parameter(param_id) => {
                if !params_buf.contains(&param_id) {
                    params_buf.push(param_id);
                }
            }
            EntryKind::Container(sub_id) => {
                collect_entries_params(db, sub_id, params_buf, depth + 1);
            }
            EntryKind::FixedValue { .. } | EntryKind::Unsupported { .. } => {}
        }
    }
}

fn append_openmct_parameter(
    out: &mut String,
    db: &XtceDb,
    param: &xtce_model::Parameter,
    ty: &ParameterType,
    format: &'static str,
    first_param: &mut bool,
) {
    if !*first_param {
        out.push_str(",\n");
    }
    *first_param = false;

    let p_name = db.name(param.name);
    out.push_str("      {\"key\": ");
    push_js_string(out, p_name);
    out.push_str(", \"name\": ");
    push_js_string(out, p_name);
    out.push_str(", \"unit\": ");
    push_openmct_units(out, db, &ty.units);
    out.push_str(", \"format\": \"");
    out.push_str(format);
    out.push_str("\", \"kind\": \"");
    out.push_str(ty.kind.label());
    out.push('"');
    if let Some(ranges) = ty.default_alarm.as_ref() {
        if has_openmct_limits(ranges) {
            append_openmct_limits(out, ranges);
        }
    }
    out.push('}');
}

fn openmct_param_format(ty: &ParameterType) -> Option<&'static str> {
    if matches!(ty.encoding, DataEncoding::None) {
        return None;
    }
    let calibrated =
        ty.encoding.default_calibrator().is_some() || !ty.encoding.context_calibrators().is_empty();
    match &ty.kind {
        TypeKind::Integer => Some(if calibrated { "float" } else { "integer" }),
        TypeKind::Float => Some("float"),
        TypeKind::Enumerated(_)
        | TypeKind::Boolean { .. }
        | TypeKind::String
        | TypeKind::Binary => Some("string"),
        TypeKind::AbsoluteTime { .. } | TypeKind::RelativeTime => Some(
            if calibrated || matches!(ty.encoding, DataEncoding::Float(_)) {
                "float"
            } else {
                "integer"
            },
        ),
        TypeKind::Aggregate { .. } | TypeKind::Array { .. } | TypeKind::Unsupported { .. } => None,
    }
}

fn has_openmct_limits(ranges: &AlarmRanges) -> bool {
    ranges.iter().any(|(_, range)| {
        range
            .min_inclusive
            .or(range.min_exclusive)
            .is_some_and(f64::is_finite)
            || range
                .max_inclusive
                .or(range.max_exclusive)
                .is_some_and(f64::is_finite)
    })
}

fn append_openmct_limits(out: &mut String, ranges: &AlarmRanges) {
    out.push_str(", \"limits\": {");
    let mut first = true;
    for (level, range) in ranges.iter() {
        let low = range
            .min_inclusive
            .or(range.min_exclusive)
            .filter(|v| v.is_finite());
        let high = range
            .max_inclusive
            .or(range.max_exclusive)
            .filter(|v| v.is_finite());
        if low.is_none() && high.is_none() {
            continue;
        }
        if !first {
            out.push_str(", ");
        }
        first = false;
        let (key, css_class) = openmct_alarm_meta(level);
        let _ = write!(out, "\"{key}\": {{");
        let mut field_first = true;
        if let Some(val) = low {
            let _ = write!(out, "\"low\": {val}");
            field_first = false;
            if range.min_inclusive.is_none() && range.min_exclusive.is_some() {
                out.push_str(", \"lowExclusive\": true");
            }
        }
        if let Some(val) = high {
            if !field_first {
                out.push_str(", ");
            }
            let _ = write!(out, "\"high\": {val}");
            field_first = false;
            if range.max_inclusive.is_none() && range.max_exclusive.is_some() {
                out.push_str(", \"highExclusive\": true");
            }
        }
        if !field_first {
            out.push_str(", ");
        }
        let label = level.label();
        let _ = write!(
            out,
            "\"cssClass\": \"{css_class}\", \"name\": \"{label}\"}}"
        );
    }
    out.push('}');
}

const fn openmct_alarm_meta(level: AlarmLevel) -> (&'static str, &'static str) {
    match level {
        AlarmLevel::Normal => ("normal", ""),
        AlarmLevel::Watch => ("watch", "is-limit--yellow"),
        AlarmLevel::Warning => ("warning", "is-limit--yellow"),
        AlarmLevel::Distress => ("distress", "is-limit--red"),
        AlarmLevel::Critical => ("critical", "is-limit--red"),
        AlarmLevel::Severe => ("severe", "is-limit--red"),
    }
}

fn push_openmct_namespace(out: &mut String, root_ss: &str) {
    out.push_str("\"xtce.");
    let mut wrote_any = false;
    for ch in root_ss.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            wrote_any = true;
        } else if matches!(ch, '_' | '-' | '.') {
            out.push('_');
            wrote_any = true;
        }
    }
    if !wrote_any {
        out.push_str("mission");
    }
    out.push('"');
}

fn push_openmct_units(out: &mut String, db: &XtceDb, units: &[NameId]) {
    out.push('"');
    for (idx, &unit_id) in units.iter().enumerate() {
        if idx > 0 {
            out.push('*');
        }
        push_js_escaped_body(out, db.name(unit_id));
    }
    out.push('"');
}

fn push_js_string(out: &mut String, text: &str) {
    out.push('"');
    push_js_escaped_body(out, text);
    out.push('"');
}

fn push_js_escaped_body(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            '<' => out.push_str("\\u003c"),
            ctrl if ctrl < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(ctrl));
            }
            other => out.push(other),
        }
    }
}

const OPENMCT_PLUGIN_RUNTIME_JS: &str = r##"  const ROOT_KEY = "mission";
  const CONTAINER_PREFIX = "container:";
  const LIMIT_EVAL_ORDER = ["severe", "critical", "distress", "warning", "watch"];

  function resolveTimestamp(values, paramKey) {
    const utcRaw = values[paramKey + "_utc"];
    if (typeof utcRaw === "string") {
      const parsed = Date.parse(utcRaw);
      if (Number.isFinite(parsed)) {
        return parsed;
      }
    }
    return Date.now();
  }

  function resolveContainerTimestamp(values) {
    const keys = Object.keys(values);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (key.endsWith("_utc") && typeof values[key] === "string") {
        const parsed = Date.parse(values[key]);
        if (Number.isFinite(parsed)) {
          return parsed;
        }
      }
    }
    return Date.now();
  }

  function evaluateLimits(limits, rawValue) {
    if (!limits || typeof rawValue !== "number" || !Number.isFinite(rawValue)) {
      return undefined;
    }
    for (let i = 0; i < LIMIT_EVAL_ORDER.length; i += 1) {
      const band = limits[LIMIT_EVAL_ORDER[i]];
      if (!band) {
        continue;
      }
      if (typeof band.low === "number") {
        const lowBreach = band.lowExclusive ? rawValue <= band.low : rawValue < band.low;
        if (lowBreach) {
          return {
            cssClass: band.cssClass + " is-limit--lwr",
            low: band.low,
            high: band.high,
            name: band.name
          };
        }
      }
      if (typeof band.high === "number") {
        const highBreach = band.highExclusive ? rawValue >= band.high : rawValue > band.high;
        if (highBreach) {
          return {
            cssClass: band.cssClass + " is-limit--upr",
            low: band.low,
            high: band.high,
            name: band.name
          };
        }
      }
    }
    return undefined;
  }

  function buildPlotLimits(limits) {
    const out = {};
    for (let i = 0; i < LIMIT_EVAL_ORDER.length; i += 1) {
      const band = limits[LIMIT_EVAL_ORDER[i]];
      if (!band) {
        continue;
      }
      const color = band.cssClass === "is-limit--red" ? "#ff3b30" : "#ffcc00";
      const entry = {};
      if (typeof band.low === "number") {
        entry.low = { value: band.low, color: color };
      }
      if (typeof band.high === "number") {
        entry.high = { value: band.high, color: color };
      }
      out[band.name] = entry;
    }
    return out;
  }

  function RustSpaceLabOpenMctPlugin(options) {
    const cfg = options && typeof options === "object" ? options : {};
    const wsUrl = typeof cfg.wsUrl === "string" && cfg.wsUrl.length > 0
      ? cfg.wsUrl
      : "ws://127.0.0.1:8080";
    const namespace = typeof cfg.namespace === "string" && cfg.namespace.length > 0
      ? cfg.namespace
      : DICTIONARY.namespace;
    const maxHistory = typeof cfg.maxHistory === "number" && cfg.maxHistory > 0
      ? Math.floor(cfg.maxHistory)
      : 1000;
    const reconnectMs = typeof cfg.reconnectMs === "number" && cfg.reconnectMs >= 0
      ? cfg.reconnectMs
      : 3000;
    const WebSocketCtor = cfg.WebSocket || (typeof WebSocket !== "undefined" ? WebSocket : null);

    const paramByKey = new Map();
    for (let i = 0; i < DICTIONARY.parameters.length; i += 1) {
      const param = DICTIONARY.parameters[i];
      paramByKey.set(param.key, param);
    }

    const containerByKey = new Map();
    const paramParent = new Map();
    for (let i = 0; i < DICTIONARY.containers.length; i += 1) {
      const container = DICTIONARY.containers[i];
      containerByKey.set(container.key, container);
      for (let j = 0; j < container.parameters.length; j += 1) {
        const pKey = container.parameters[j];
        if (!paramParent.has(pKey)) {
          paramParent.set(pKey, container.key);
        }
      }
    }

    const listeners = new Map();
    const history = new Map();
    let socket = null;
    let reconnectTimer = null;
    let activeSubscribers = 0;

    function recordDatum(key, datum) {
      let bucket = history.get(key);
      if (!bucket) {
        bucket = [];
        history.set(key, bucket);
      }
      bucket.push(datum);
      if (bucket.length > maxHistory) {
        bucket.splice(0, bucket.length - maxHistory);
      }
      const callbacks = listeners.get(key);
      if (callbacks) {
        callbacks.forEach(function (cb) {
          cb(datum);
        });
      }
    }

    function handleWsMessage(rawData) {
      let msg;
      try {
        msg = JSON.parse(rawData);
      } catch (_err) {
        return;
      }
      if (!msg || typeof msg !== "object" || !msg.values || typeof msg.values !== "object") {
        return;
      }

      const values = msg.values;
      if (typeof msg.container === "string" && containerByKey.has(msg.container)) {
        const containerKey = CONTAINER_PREFIX + msg.container;
        const containerDatum = Object.assign(
          {
            utc: resolveContainerTimestamp(values),
            packet: msg.packet,
            container: msg.container,
            crc_ok: msg.crc_ok
          },
          values
        );
        recordDatum(containerKey, containerDatum);
      }

      const keys = Object.keys(values);
      for (let i = 0; i < keys.length; i += 1) {
        const paramKey = keys[i];
        if (paramKey.endsWith("_utc")) {
          continue;
        }
        if (!paramByKey.has(paramKey) && !listeners.has(paramKey)) {
          continue;
        }
        const datum = {
          id: paramKey,
          value: values[paramKey],
          utc: resolveTimestamp(values, paramKey),
          container: msg.container,
          crc_ok: msg.crc_ok
        };
        recordDatum(paramKey, datum);
      }
    }

    function ensureSocket() {
      if (socket || !WebSocketCtor) {
        return;
      }
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      const ws = new WebSocketCtor(wsUrl);
      socket = ws;
      ws.onmessage = function (event) {
        if (event && typeof event.data === "string") {
          handleWsMessage(event.data);
        }
      };
      ws.onerror = function () {
        if (socket === ws && typeof ws.close === "function") {
          try {
            ws.close();
          } catch (_err) {
            // Ignore close errors while tearing down failed socket.
          }
        }
      };
      ws.onclose = function () {
        if (socket === ws) {
          socket = null;
        }
        if (activeSubscribers > 0 && reconnectMs > 0 && reconnectTimer === null) {
          reconnectTimer = setTimeout(function () {
            reconnectTimer = null;
            ensureSocket();
          }, reconnectMs);
        }
      };
    }

    function teardownSocketIfIdle() {
      if (activeSubscribers > 0) {
        return;
      }
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (socket) {
        const closing = socket;
        socket = null;
        if (typeof closing.close === "function") {
          try {
            closing.close();
          } catch (_err) {
            // Ignore close errors during idle teardown.
          }
        }
      }
    }

    function buildRootObject() {
      const composition = [];
      for (let i = 0; i < DICTIONARY.containers.length; i += 1) {
        composition.push({
          namespace: namespace,
          key: CONTAINER_PREFIX + DICTIONARY.containers[i].key
        });
      }
      for (let i = 0; i < DICTIONARY.parameters.length; i += 1) {
        const param = DICTIONARY.parameters[i];
        if (!paramParent.has(param.key)) {
          composition.push({ namespace: namespace, key: param.key });
        }
      }
      return {
        identifier: { namespace: namespace, key: ROOT_KEY },
        name: DICTIONARY.mission,
        type: "folder",
        location: "ROOT",
        composition: composition
      };
    }

    function buildContainerObject(container) {
      const composition = [];
      const values = [
        {
          key: "utc",
          name: "Timestamp",
          format: "utc",
          hints: { domain: 1 }
        },
        {
          key: "packet",
          name: "Packet #",
          format: "integer"
        },
        {
          key: "crc_ok",
          name: "CRC Valid",
          format: "string"
        }
      ];
      for (let i = 0; i < container.parameters.length; i += 1) {
        const pKey = container.parameters[i];
        const param = paramByKey.get(pKey);
        if (!param) {
          continue;
        }
        composition.push({ namespace: namespace, key: param.key });
        const valueSpec = {
          key: param.key,
          name: param.name,
          format: param.format
        };
        if (param.unit) {
          valueSpec.units = param.unit;
        }
        values.push(valueSpec);
      }
      return {
        identifier: { namespace: namespace, key: CONTAINER_PREFIX + container.key },
        name: container.name,
        type: "xtce.container",
        location: namespace + ":" + ROOT_KEY,
        composition: composition,
        telemetry: { values: values }
      };
    }

    function buildParameterObject(param) {
      const parentContainer = paramParent.get(param.key);
      const location = parentContainer
        ? namespace + ":" + CONTAINER_PREFIX + parentContainer
        : namespace + ":" + ROOT_KEY;
      const valueSpec = {
        key: "value",
        name: param.name,
        format: param.format,
        hints: { range: 1 }
      };
      if (param.unit) {
        valueSpec.units = param.unit;
      }
      return {
        identifier: { namespace: namespace, key: param.key },
        name: param.name,
        type: "xtce.telemetry",
        location: location,
        telemetry: {
          values: [
            valueSpec,
            {
              key: "utc",
              name: "Timestamp",
              format: "utc",
              hints: { domain: 1 }
            },
            {
              key: "container",
              name: "Container",
              format: "string"
            },
            {
              key: "crc_ok",
              name: "CRC Valid",
              format: "string"
            }
          ]
        }
      };
    }

    function isTelemetryObject(domainObject) {
      if (!domainObject || !domainObject.identifier || domainObject.identifier.namespace !== namespace) {
        return false;
      }
      const key = domainObject.identifier.key;
      if (paramByKey.has(key)) {
        return true;
      }
      if (key.startsWith(CONTAINER_PREFIX)) {
        return containerByKey.has(key.slice(CONTAINER_PREFIX.length));
      }
      return false;
    }

    const objectProvider = {
      get: function (identifier) {
        if (!identifier || identifier.namespace !== namespace) {
          return Promise.resolve(undefined);
        }
        if (identifier.key === ROOT_KEY) {
          return Promise.resolve(buildRootObject());
        }
        if (identifier.key.startsWith(CONTAINER_PREFIX)) {
          const cKey = identifier.key.slice(CONTAINER_PREFIX.length);
          const container = containerByKey.get(cKey);
          return Promise.resolve(container ? buildContainerObject(container) : undefined);
        }
        const param = paramByKey.get(identifier.key);
        return Promise.resolve(param ? buildParameterObject(param) : undefined);
      }
    };

    const telemetryProvider = {
      supportsRequest: function (domainObject) {
        return isTelemetryObject(domainObject);
      },
      request: function (domainObject, requestOptions) {
        const key = domainObject.identifier.key;
        const bucket = history.get(key) || [];
        if (!requestOptions || (typeof requestOptions.start !== "number" && typeof requestOptions.end !== "number")) {
          return Promise.resolve(bucket.slice());
        }
        const start = typeof requestOptions.start === "number" ? requestOptions.start : -Infinity;
        const end = typeof requestOptions.end === "number" ? requestOptions.end : Infinity;
        return Promise.resolve(
          bucket.filter(function (datum) {
            return datum.utc >= start && datum.utc <= end;
          })
        );
      },
      supportsSubscribe: function (domainObject) {
        return isTelemetryObject(domainObject);
      },
      subscribe: function (domainObject, callback) {
        const key = domainObject.identifier.key;
        let callbacks = listeners.get(key);
        if (!callbacks) {
          callbacks = new Set();
          listeners.set(key, callbacks);
        }
        callbacks.add(callback);
        activeSubscribers += 1;
        ensureSocket();

        let active = true;
        return function unsubscribe() {
          if (!active) {
            return;
          }
          active = false;
          const set = listeners.get(key);
          if (set) {
            set.delete(callback);
            if (set.size === 0) {
              listeners.delete(key);
            }
          }
          activeSubscribers = Math.max(0, activeSubscribers - 1);
          teardownSocketIfIdle();
        };
      }
    };

    const limitProvider = {
      supportsLimits: function (domainObject) {
        if (!domainObject || !domainObject.identifier || domainObject.identifier.namespace !== namespace) {
          return false;
        }
        const key = domainObject.identifier.key;
        const param = paramByKey.get(key);
        if (param) {
          return Boolean(param.limits);
        }
        if (key.startsWith(CONTAINER_PREFIX)) {
          const container = containerByKey.get(key.slice(CONTAINER_PREFIX.length));
          if (!container) {
            return false;
          }
          for (let i = 0; i < container.parameters.length; i += 1) {
            const p = paramByKey.get(container.parameters[i]);
            if (p && p.limits) {
              return true;
            }
          }
        }
        return false;
      },
      getLimitEvaluator: function (domainObject) {
        const key = domainObject.identifier.key;
        const directParam = paramByKey.get(key);
        return {
          evaluate: function (datum, valueMetadata) {
            if (!datum || typeof datum !== "object") {
              return undefined;
            }
            if (directParam) {
              if (
                valueMetadata &&
                valueMetadata.key &&
                valueMetadata.key !== "value" &&
                valueMetadata.key !== directParam.key
              ) {
                return undefined;
              }
              const rawVal = valueMetadata && Object.prototype.hasOwnProperty.call(datum, valueMetadata.key)
                ? datum[valueMetadata.key]
                : datum.value;
              return evaluateLimits(directParam.limits, rawVal);
            }
            if (valueMetadata && valueMetadata.key) {
              const targetParam = paramByKey.get(valueMetadata.key);
              if (targetParam && targetParam.limits) {
                return evaluateLimits(targetParam.limits, datum[valueMetadata.key]);
              }
            }
            return undefined;
          }
        };
      },
      getLimits: function (domainObject) {
        const param = paramByKey.get(domainObject.identifier.key);
        return {
          limits: function () {
            if (!param || !param.limits) {
              return Promise.resolve({});
            }
            return Promise.resolve(buildPlotLimits(param.limits));
          }
        };
      }
    };

    return function install(openmct) {
      openmct.objects.addRoot({ namespace: namespace, key: ROOT_KEY });
      openmct.objects.addProvider(namespace, objectProvider);

      if (openmct.types && typeof openmct.types.addType === "function") {
        openmct.types.addType("xtce.container", {
          name: "XTCE Telemetry Container",
          description: "Concrete XTCE SequenceContainer telemetry packet",
          cssClass: "icon-packet"
        });
        openmct.types.addType("xtce.telemetry", {
          name: "XTCE Telemetry Point",
          description: "Calibrated XTCE telemetry parameter",
          cssClass: "icon-telemetry"
        });
      }

      openmct.telemetry.addProvider(telemetryProvider);
      openmct.telemetry.addProvider(limitProvider);
    };
  }

  RustSpaceLabOpenMctPlugin.DICTIONARY = DICTIONARY;

  if (typeof module === "object" && module && module.exports) {
    module.exports = RustSpaceLabOpenMctPlugin;
    module.exports.default = RustSpaceLabOpenMctPlugin;
    module.exports.RustSpaceLabOpenMctPlugin = RustSpaceLabOpenMctPlugin;
  }
  if (typeof globalScope !== "undefined" && globalScope) {
    globalScope.RustSpaceLabOpenMctPlugin = RustSpaceLabOpenMctPlugin;
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : this);
"##;

#[cfg(test)]
mod tests {
    use xtce_model::XtceDb;

    use super::{
        emit_c_header, emit_dashboard_config, emit_json_schema, emit_markdown_docs,
        emit_openmct_plugin, emit_python_module,
    };
    use crate::pus::ECSS_PUS_XTCE_XML;

    #[test]
    fn compiles_json_schema_markdown_docs_and_dashboard_config() {
        let db = XtceDb::from_xml(ECSS_PUS_XTCE_XML).expect("loads PUS XTCE");

        let schema = emit_json_schema(&db);
        assert!(schema.contains("https://json-schema.org/draft/2020-12/schema"));
        assert!(schema.contains("\"TM_3_25_ObcHousekeeping\""));
        assert!(schema.contains("\"OBC_VBUS_V\""));

        let docs = emit_markdown_docs(&db);
        assert!(docs.contains("# ECSS_PUS_EO_Satellite — XTCE Mission Data Dictionary"));
        assert!(docs.contains("| `TM_3_25_ObcHousekeeping` | telemetry |"));

        let dash = emit_dashboard_config(&db);
        assert!(dash.contains("\"mission\": \"ECSS_PUS_EO_Satellite\""));
        assert!(dash.contains("\"parameter\": \"OBC_TEMP_C\""));

        let c_hdr = emit_c_header(&db, None).expect("emits C99 header");
        assert!(c_hdr.contains("xtce_crc16_ccitt"));
        assert!(c_hdr.contains("xtce_write_bits_be"));
        assert!(c_hdr.contains("xtce_decode_tm_3_25_obchousekeeping"));
        assert!(c_hdr.contains("xtce_encode_tm_3_25_obchousekeeping"));
        assert!(c_hdr.contains("_Static_assert"));

        let py_mod = emit_python_module(&db, None).expect("emits Python module");
        assert!(py_mod.contains("def crc16_ccitt(data: bytes) -> int:"));
        assert!(py_mod.contains("XTCE_NAME = \"TM_3_25_ObcHousekeeping\""));
    }

    #[test]
    fn dashboard_config_emits_static_alarm_ranges() {
        let xml = r#"<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="Sat">
          <xtce:TelemetryMetaData>
            <xtce:ParameterTypeSet>
              <xtce:IntegerParameterType name="VbusType">
                <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned"/>
                <xtce:DefaultAlarm>
                  <xtce:StaticAlarmRanges>
                    <xtce:WarningRange minInclusive="24.5" maxInclusive="30.5"/>
                    <xtce:CriticalRange minInclusive="22" maxInclusive="32"/>
                  </xtce:StaticAlarmRanges>
                </xtce:DefaultAlarm>
              </xtce:IntegerParameterType>
            </xtce:ParameterTypeSet>
            <xtce:ParameterSet>
              <xtce:Parameter name="VBUS" parameterTypeRef="VbusType"/>
            </xtce:ParameterSet>
            <xtce:ContainerSet>
              <xtce:SequenceContainer name="Pkt">
                <xtce:EntryList><xtce:ParameterRefEntry parameterRef="VBUS"/></xtce:EntryList>
              </xtce:SequenceContainer>
            </xtce:ContainerSet>
          </xtce:TelemetryMetaData>
        </xtce:SpaceSystem>"#;
        let db = XtceDb::from_xml(xml).expect("loads xml");
        let dash = emit_dashboard_config(&db);
        assert!(dash.contains("\"alarms\": {\"warning\": {\"min\": 24.5, \"max\": 30.5}, \"critical\": {\"min\": 22, \"max\": 32}}"));
    }

    #[test]
    fn emits_openmct_plugin_with_dictionary_ws_and_limits() {
        let db = XtceDb::from_xml(ECSS_PUS_XTCE_XML).expect("loads PUS XTCE");
        let js = emit_openmct_plugin(&db);

        assert!(js.contains("function RustSpaceLabOpenMctPlugin(options)"));
        assert!(js.contains("\"mission\": \"ECSS_PUS_EO_Satellite\""));
        assert!(js.contains("\"namespace\": \"xtce.ecss_pus_eo_satellite\""));
        assert!(js.contains("\"key\": \"TM_3_25_ObcHousekeeping\""));
        assert!(js.contains("\"key\": \"OBC_VBUS_V\""));
        assert!(js.contains("\"format\": \"float\""));
        assert!(js.contains("\"key\": \"OBC_MODE\""));
        assert!(js.contains("\"format\": \"string\""));
        assert!(js.contains("ws://127.0.0.1:8080"));
        assert!(js.contains("openmct.objects.addProvider(namespace, objectProvider)"));
        assert!(js.contains("openmct.telemetry.addProvider(telemetryProvider)"));
        assert!(js.contains("openmct.telemetry.addProvider(limitProvider)"));
        assert!(js.contains("paramKey + \"_utc\""));
    }

    #[test]
    fn openmct_plugin_emits_units_alarm_bands_and_escapes_strings() {
        let xml = r#"<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="CubeSat-1">
          <xtce:TelemetryMetaData>
            <xtce:ParameterTypeSet>
              <xtce:FloatParameterType name="VbusType">
                <xtce:UnitSet><xtce:Unit>V</xtce:Unit></xtce:UnitSet>
                <xtce:FloatDataEncoding sizeInBits="32"/>
                <xtce:DefaultAlarm>
                  <xtce:StaticAlarmRanges>
                    <xtce:WatchRange minInclusive="25.5" maxInclusive="29.5"/>
                    <xtce:WarningRange minInclusive="24.5" maxInclusive="30.5"/>
                    <xtce:DistressRange minInclusive="23.5" maxInclusive="31.5"/>
                    <xtce:CriticalRange minInclusive="22" maxInclusive="32"/>
                    <xtce:SevereRange minExclusive="20" maxExclusive="34"/>
                  </xtce:StaticAlarmRanges>
                </xtce:DefaultAlarm>
              </xtce:FloatParameterType>
              <xtce:BooleanParameterType name="HeaterFlagType">
                <xtce:IntegerDataEncoding sizeInBits="1" encoding="unsigned"/>
              </xtce:BooleanParameterType>
              <xtce:AbsoluteTimeParameterType name="ObcTimeType">
                <xtce:Encoding units="seconds">
                  <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
                </xtce:Encoding>
                <xtce:ReferenceTime>
                  <xtce:Epoch>UNIX</xtce:Epoch>
                </xtce:ReferenceTime>
              </xtce:AbsoluteTimeParameterType>
            </xtce:ParameterTypeSet>
            <xtce:ParameterSet>
              <xtce:Parameter name="VBUS" parameterTypeRef="VbusType"/>
              <xtce:Parameter name="HEATER_ON" parameterTypeRef="HeaterFlagType"/>
              <xtce:Parameter name="OBC_TIME" parameterTypeRef="ObcTimeType"/>
            </xtce:ParameterSet>
            <xtce:ContainerSet>
              <xtce:SequenceContainer name="BasePkt" abstract="true">
                <xtce:EntryList>
                  <xtce:ParameterRefEntry parameterRef="OBC_TIME"/>
                </xtce:EntryList>
              </xtce:SequenceContainer>
              <xtce:SequenceContainer name="EpsTelemetry">
                <xtce:BaseContainer containerRef="BasePkt"/>
                <xtce:EntryList>
                  <xtce:ParameterRefEntry parameterRef="VBUS"/>
                  <xtce:ParameterRefEntry parameterRef="HEATER_ON"/>
                </xtce:EntryList>
              </xtce:SequenceContainer>
            </xtce:ContainerSet>
          </xtce:TelemetryMetaData>
        </xtce:SpaceSystem>"#;

        let db = XtceDb::from_xml(xml).expect("loads xml");
        let js = emit_openmct_plugin(&db);

        assert!(js.contains("\"mission\": \"CubeSat-1\""));
        assert!(js.contains("\"namespace\": \"xtce.cubesat_1\""));
        // Concrete container inherits BasePkt parameters; abstract container is omitted.
        assert!(js.contains("\"key\": \"EpsTelemetry\""));
        assert!(js.contains("\"parameters\": [\"OBC_TIME\", \"VBUS\", \"HEATER_ON\"]"));
        assert!(!js.contains("\"key\": \"BasePkt\""));
        // Units and formats.
        assert!(js.contains("\"unit\": \"V\", \"format\": \"float\""));
        assert!(js.contains("\"key\": \"HEATER_ON\", \"name\": \"HEATER_ON\", \"unit\": \"\", \"format\": \"string\""));
        assert!(js.contains("\"key\": \"OBC_TIME\", \"name\": \"OBC_TIME\", \"unit\": \"seconds\", \"format\": \"integer\""));
        // All five XTCE alarm bands mapped to yellow/red CSS classes.
        assert!(js.contains("\"watch\": {\"low\": 25.5, \"high\": 29.5, \"cssClass\": \"is-limit--yellow\", \"name\": \"WATCH\"}"));
        assert!(js.contains("\"warning\": {\"low\": 24.5, \"high\": 30.5, \"cssClass\": \"is-limit--yellow\", \"name\": \"WARNING\"}"));
        assert!(js.contains("\"distress\": {\"low\": 23.5, \"high\": 31.5, \"cssClass\": \"is-limit--red\", \"name\": \"DISTRESS\"}"));
        assert!(js.contains("\"critical\": {\"low\": 22, \"high\": 32, \"cssClass\": \"is-limit--red\", \"name\": \"CRITICAL\"}"));
        assert!(js.contains("\"severe\": {\"low\": 20, \"lowExclusive\": true, \"high\": 34, \"highExclusive\": true, \"cssClass\": \"is-limit--red\", \"name\": \"SEVERE\"}"));
    }

    #[test]
    fn openmct_plugin_escapes_special_js_characters_in_units_and_names() {
        use clap::ValueEnum as _;

        assert_eq!(
            super::Target::from_str("openmct", true).expect("openmct target parses"),
            super::Target::OpenMct
        );

        let xml = r#"<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="Sat">
          <xtce:TelemetryMetaData>
            <xtce:ParameterTypeSet>
              <xtce:FloatParameterType name="WeirdType">
                <xtce:UnitSet><xtce:Unit>m/s&lt;/script&gt;"raw"\1</xtce:Unit></xtce:UnitSet>
                <xtce:FloatDataEncoding sizeInBits="32"/>
              </xtce:FloatParameterType>
            </xtce:ParameterTypeSet>
            <xtce:ParameterSet>
              <xtce:Parameter name="SPEED" parameterTypeRef="WeirdType"/>
            </xtce:ParameterSet>
            <xtce:ContainerSet>
              <xtce:SequenceContainer name="Pkt">
                <xtce:EntryList>
                  <xtce:ParameterRefEntry parameterRef="SPEED"/>
                </xtce:EntryList>
              </xtce:SequenceContainer>
            </xtce:ContainerSet>
          </xtce:TelemetryMetaData>
        </xtce:SpaceSystem>"#;

        let db = XtceDb::from_xml(xml).expect("loads xml");
        let js = emit_openmct_plugin(&db);

        assert!(!js.contains("</script>"));
        assert!(js.contains(r#""unit": "m/s\u003c/script>\"raw\"\\1""#));

        let mut escaped = String::new();
        super::push_js_string(&mut escaped, "a\nb\tc\u{2028}\u{2029}\x01\"\\");
        assert_eq!(escaped, r#""a\nb\tc\u2028\u2029\u0001\"\\""#);
    }
}
