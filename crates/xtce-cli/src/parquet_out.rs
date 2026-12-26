//! Columnar Apache Parquet export (`xtce decode --format parquet -o telemetry.parquet`).
//!
//! Translates an [`XtceDb`] schema (filtered by optional `--param` selectors) into a strongly
//! typed Arrow [`Schema`] and streams decoded telemetry packets in bounded [`BATCH_SIZE`]-row
//! [`RecordBatch`] chunks through [`ArrowWriter`] with Snappy compression.
//!
//! Because every batch flushes after at most [`BATCH_SIZE`] rows, peak memory stays bounded
//! even when exporting multi-gigabyte CCSDS downlinks for DuckDB, Polars, or PyArrow.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use arrow_array::ArrayRef;
use arrow_array::RecordBatch;
use arrow_array::builder::{
    BinaryBuilder, BooleanBuilder, Float64Builder, Int64Builder, StringBuilder, UInt64Builder,
};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use xtce_decode::{DecodedPacket, EngValue, RawValue};
use xtce_model::{DataEncoding, ParamId, ParameterType, TypeKind, XtceDb};

/// Maximum number of decoded packets buffered in memory before flushing a [`RecordBatch`].
pub const BATCH_SIZE: usize = 4_096;

/// Average bytes reserved per variable-width cell (`Utf8` / `Binary`) per batch.
const AVG_VAR_BYTES_PER_ROW: usize = 16;

/// Summary returned by [`ParquetSink::finish`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParquetStats {
    /// Total decoded packet rows written to the Parquet file.
    pub rows: u64,
    /// Number of Parquet row groups committed to the footer.
    pub row_groups: usize,
    /// Total Arrow schema columns (including `packet_index` and `container`).
    pub columns: usize,
}

/// Typed Arrow array builder for a single telemetry parameter column.
enum ColumnBuilder {
    Int64(Int64Builder),
    Float64(Float64Builder),
    Boolean(BooleanBuilder),
    Binary(BinaryBuilder),
    Utf8(StringBuilder),
}

impl ColumnBuilder {
    fn for_data_type(data_type: &DataType) -> Self {
        match data_type {
            DataType::Int64 => Self::Int64(Int64Builder::with_capacity(BATCH_SIZE)),
            DataType::Float64 => Self::Float64(Float64Builder::with_capacity(BATCH_SIZE)),
            DataType::Boolean => Self::Boolean(BooleanBuilder::with_capacity(BATCH_SIZE)),
            DataType::Binary => Self::Binary(BinaryBuilder::with_capacity(
                BATCH_SIZE,
                BATCH_SIZE * AVG_VAR_BYTES_PER_ROW,
            )),
            _ => Self::Utf8(StringBuilder::with_capacity(
                BATCH_SIZE,
                BATCH_SIZE * AVG_VAR_BYTES_PER_ROW,
            )),
        }
    }

    fn append_null(&mut self) {
        match self {
            Self::Int64(builder) => builder.append_null(),
            Self::Float64(builder) => builder.append_null(),
            Self::Boolean(builder) => builder.append_null(),
            Self::Binary(builder) => builder.append_null(),
            Self::Utf8(builder) => builder.append_null(),
        }
    }

    fn finish_array(&mut self) -> ArrayRef {
        match self {
            Self::Int64(builder) => Arc::new(builder.finish()),
            Self::Float64(builder) => Arc::new(builder.finish()),
            Self::Boolean(builder) => Arc::new(builder.finish()),
            Self::Binary(builder) => Arc::new(builder.finish()),
            Self::Utf8(builder) => Arc::new(builder.finish()),
        }
    }
}

/// Which projection of a decoded parameter populates a Parquet column.
enum ColumnKind {
    /// Engineering value (calibrated numeric, enum label, bool, string, or binary).
    Eng,
    /// Raw encoded packet value (`--raw`).
    Raw,
    /// ISO-8601 UTC timestamp derived from an `AbsoluteTime` parameter's `<Epoch>`.
    Utc { epoch: String },
}

/// One parameter-backed column in [`ParquetSink`].
struct ColumnSlot {
    param_id: ParamId,
    kind: ColumnKind,
    builder: ColumnBuilder,
}

/// Streaming Apache Parquet writer for decoded XTCE telemetry packets.
pub struct ParquetSink<W: Write + Send> {
    schema: Arc<Schema>,
    writer: ArrowWriter<W>,
    packet_index: UInt64Builder,
    container: StringBuilder,
    columns: Vec<ColumnSlot>,
    scratch: String,
    buffered_rows: usize,
    total_rows: u64,
}

impl ParquetSink<File> {
    /// Creates a new Parquet file at `path` whose schema is derived from `db`.
    ///
    /// # Errors
    ///
    /// Returns an error if the output file cannot be created or the Arrow/Parquet writer
    /// cannot be initialised.
    pub fn create(
        path: &Path,
        db: &XtceDb,
        only: &[String],
        show_raw: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let file = File::create(path)?;
        Self::new(file, db, only, show_raw)
    }
}

impl<W: Write + Send> ParquetSink<W> {
    /// Wraps any `Write + Send` destination in a streaming [`ParquetSink`].
    ///
    /// # Errors
    ///
    /// Returns an error if the Arrow/Parquet writer fails to initialise.
    pub fn new(
        writer: W,
        db: &XtceDb,
        only: &[String],
        show_raw: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (schema, columns) = build_schema_and_columns(db, only, show_raw);
        let props = WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_max_row_group_size(BATCH_SIZE * 16)
            .build();
        let arrow_writer = ArrowWriter::try_new(writer, Arc::clone(&schema), Some(props))?;

        Ok(Self {
            schema,
            writer: arrow_writer,
            packet_index: UInt64Builder::with_capacity(BATCH_SIZE),
            container: StringBuilder::with_capacity(BATCH_SIZE, BATCH_SIZE * AVG_VAR_BYTES_PER_ROW),
            columns,
            scratch: String::with_capacity(64),
            buffered_rows: 0,
            total_rows: 0,
        })
    }

    /// Appends one decoded packet as a row, flushing a [`RecordBatch`] every [`BATCH_SIZE`] rows.
    ///
    /// # Errors
    ///
    /// Returns an error if flushing a completed batch to the underlying Parquet writer fails.
    pub fn push_packet(
        &mut self,
        index: u64,
        packet: &DecodedPacket<'_, '_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let db = packet.db();
        let container_name = db
            .container(packet.container())
            .map_or("?", |container| db.name(container.name));

        self.packet_index.append_value(index);
        self.container.append_value(container_name);

        for slot in &mut self.columns {
            append_column_slot(slot, packet, &mut self.scratch);
        }

        self.buffered_rows += 1;
        self.total_rows += 1;

        if self.buffered_rows >= BATCH_SIZE {
            self.flush_batch()?;
        }
        Ok(())
    }

    /// Flushes any buffered rows and writes the Apache Parquet footer metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if writing the final batch or closing the Parquet file fails.
    pub fn finish(mut self) -> Result<ParquetStats, Box<dyn std::error::Error>> {
        self.flush_batch()?;
        let column_count = self.schema.fields().len();
        let total_rows = self.total_rows;
        let metadata = self.writer.close()?;
        Ok(ParquetStats {
            rows: total_rows,
            row_groups: metadata.row_groups.len(),
            columns: column_count,
        })
    }

    fn flush_batch(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if self.buffered_rows == 0 {
            return Ok(());
        }
        let mut arrays: Vec<ArrayRef> = Vec::with_capacity(2 + self.columns.len());
        arrays.push(Arc::new(self.packet_index.finish()));
        arrays.push(Arc::new(self.container.finish()));
        for slot in &mut self.columns {
            arrays.push(slot.builder.finish_array());
        }
        let batch = RecordBatch::try_new(Arc::clone(&self.schema), arrays)?;
        self.writer.write(&batch)?;
        self.buffered_rows = 0;
        Ok(())
    }
}

/// Builds the Arrow schema and matching typed column builders from `db`.
fn build_schema_and_columns(
    db: &XtceDb,
    only: &[String],
    show_raw: bool,
) -> (Arc<Schema>, Vec<ColumnSlot>) {
    let mut fields = vec![
        Field::new("packet_index", DataType::UInt64, false),
        Field::new("container", DataType::Utf8, false),
    ];

    // Count leaf names among selected scalar parameters so duplicate leaf names across
    // nested SpaceSystems fall back to their qualified XTCE paths cleanly.
    let mut leaf_counts: HashMap<&str, usize> = HashMap::new();
    for param in db.parameters() {
        let ty = db.parameter_type(param.type_id);
        if is_composite_type(ty) {
            continue;
        }
        let leaf = db.name(param.name);
        if !crate::decode::wanted(only, leaf) {
            continue;
        }
        *leaf_counts.entry(leaf).or_insert(0) += 1;
    }

    let mut used_names: HashSet<String> = HashSet::with_capacity(leaf_counts.len() * 2 + 2);
    used_names.insert("packet_index".to_owned());
    used_names.insert("container".to_owned());

    let mut columns = Vec::with_capacity(leaf_counts.len());

    for (idx, param) in db.parameters().iter().enumerate() {
        let Ok(raw_id) = u32::try_from(idx) else {
            break;
        };
        register_parameter_columns(
            db,
            ParamId::new(raw_id),
            param,
            only,
            show_raw,
            &leaf_counts,
            &mut used_names,
            &mut fields,
            &mut columns,
        );
    }

    (Arc::new(Schema::new(fields)), columns)
}

#[allow(clippy::too_many_arguments)]
fn register_parameter_columns(
    db: &XtceDb,
    param_id: ParamId,
    param: &xtce_model::Parameter,
    only: &[String],
    show_raw: bool,
    leaf_counts: &HashMap<&str, usize>,
    used_names: &mut HashSet<String>,
    fields: &mut Vec<Field>,
    columns: &mut Vec<ColumnSlot>,
) {
    let ty = db.parameter_type(param.type_id);
    if is_composite_type(ty) {
        return;
    }
    let leaf = db.name(param.name);
    if !crate::decode::wanted(only, leaf) {
        return;
    }

    let preferred = if leaf_counts.get(leaf).copied().unwrap_or(0) > 1 {
        db.name(param.qualified_name)
    } else {
        leaf
    };
    let base_name = claim_unique_name(used_names, preferred);

    let eng_dt = eng_data_type(ty);
    fields.push(Field::new(base_name.clone(), eng_dt.clone(), true));
    columns.push(ColumnSlot {
        param_id,
        kind: ColumnKind::Eng,
        builder: ColumnBuilder::for_data_type(&eng_dt),
    });

    if let Some(epoch_id) = absolute_time_epoch(ty) {
        let utc_candidate = format!("{base_name}_utc");
        let utc_name = claim_unique_name(used_names, &utc_candidate);
        fields.push(Field::new(utc_name, DataType::Utf8, true));
        columns.push(ColumnSlot {
            param_id,
            kind: ColumnKind::Utc {
                epoch: db.name(epoch_id).to_owned(),
            },
            builder: ColumnBuilder::for_data_type(&DataType::Utf8),
        });
    }

    if show_raw {
        let raw_dt = raw_data_type(ty);
        let raw_candidate = format!("{base_name}_raw");
        let raw_name = claim_unique_name(used_names, &raw_candidate);
        fields.push(Field::new(raw_name, raw_dt.clone(), true));
        columns.push(ColumnSlot {
            param_id,
            kind: ColumnKind::Raw,
            builder: ColumnBuilder::for_data_type(&raw_dt),
        });
    }
}

/// Returns `true` for container-like parameter types (`Aggregate` / `Array`) whose expanded
/// scalar members are emitted as separate parameters in [`XtceDb::parameters`].
const fn is_composite_type(ty: Option<&ParameterType>) -> bool {
    matches!(
        ty,
        Some(ParameterType {
            kind: TypeKind::Aggregate { .. } | TypeKind::Array { .. },
            ..
        })
    )
}

/// Returns `true` if `ty` declares a default or context calibrator.
fn has_calibrator(ty: &ParameterType) -> bool {
    ty.encoding.default_calibrator().is_some() || !ty.encoding.context_calibrators().is_empty()
}

/// Returns the `<Epoch>` name handle for an `AbsoluteTime` parameter type, if declared.
const fn absolute_time_epoch(ty: Option<&ParameterType>) -> Option<xtce_model::NameId> {
    match ty {
        Some(ParameterType {
            kind: TypeKind::AbsoluteTime { epoch, .. },
            ..
        }) => *epoch,
        _ => None,
    }
}

/// Maps an XTCE [`ParameterType`] to the Arrow [`DataType`] for its engineering column.
fn eng_data_type(ty: Option<&ParameterType>) -> DataType {
    let Some(ty) = ty else {
        return DataType::Utf8;
    };
    let calibrated = has_calibrator(ty);
    match &ty.kind {
        TypeKind::Integer => {
            if calibrated {
                DataType::Float64
            } else {
                DataType::Int64
            }
        }
        TypeKind::Float => DataType::Float64,
        TypeKind::Boolean { .. } => DataType::Boolean,
        TypeKind::Binary => DataType::Binary,
        TypeKind::Enumerated(_) | TypeKind::String => DataType::Utf8,
        TypeKind::AbsoluteTime { .. } | TypeKind::RelativeTime => {
            if calibrated || matches!(ty.encoding, DataEncoding::Float(_)) {
                DataType::Float64
            } else if matches!(ty.encoding, DataEncoding::Integer(_)) {
                DataType::Int64
            } else if matches!(ty.encoding, DataEncoding::Binary(_)) {
                DataType::Binary
            } else {
                DataType::Utf8
            }
        }
        TypeKind::Aggregate { .. } | TypeKind::Array { .. } | TypeKind::Unsupported { .. } => {
            DataType::Utf8
        }
    }
}

/// Maps an XTCE [`ParameterType`]'s raw encoding to the Arrow [`DataType`] for `--raw` columns.
const fn raw_data_type(ty: Option<&ParameterType>) -> DataType {
    let Some(ty) = ty else {
        return DataType::Utf8;
    };
    match &ty.encoding {
        DataEncoding::Integer(_) => DataType::Int64,
        DataEncoding::Float(_) => DataType::Float64,
        DataEncoding::Binary(_) | DataEncoding::String(_) => DataType::Binary,
        DataEncoding::None => DataType::Utf8,
    }
}

/// Claims a column name unique within `used`, appending a numeric suffix only on collision.
fn claim_unique_name(used: &mut HashSet<String>, preferred: &str) -> String {
    if !used.contains(preferred) {
        let owned = preferred.to_owned();
        used.insert(owned.clone());
        return owned;
    }
    let mut candidate = String::with_capacity(preferred.len() + 8);
    let mut suffix = 2usize;
    loop {
        candidate.clear();
        let _ = write!(candidate, "{preferred}_{suffix}");
        if !used.contains(&candidate) {
            break;
        }
        suffix += 1;
    }
    used.insert(candidate.clone());
    candidate
}

/// Appends one packet's value (or `NULL` if absent from this container) to `slot`.
#[inline]
fn append_column_slot(slot: &mut ColumnSlot, packet: &DecodedPacket<'_, '_>, scratch: &mut String) {
    let Some(value) = packet.get(slot.param_id) else {
        slot.builder.append_null();
        return;
    };
    match &slot.kind {
        ColumnKind::Eng => append_eng_value(&mut slot.builder, &value.eng, scratch),
        ColumnKind::Raw => append_raw_value(&mut slot.builder, &value.raw, scratch),
        ColumnKind::Utc { epoch } => {
            append_utc_value(&mut slot.builder, epoch, &value.eng, scratch);
        }
    }
}

#[allow(clippy::cast_possible_wrap)]
const fn u64_to_i64(value: u64) -> i64 {
    value as i64
}

fn append_eng_value(builder: &mut ColumnBuilder, eng: &EngValue<'_, '_>, scratch: &mut String) {
    match builder {
        ColumnBuilder::Int64(b) => match eng {
            EngValue::Signed(v) => b.append_value(*v),
            EngValue::Unsigned(v) => b.append_value(u64_to_i64(*v)),
            EngValue::Bool(flag) => b.append_value(i64::from(*flag)),
            EngValue::Float(_) | EngValue::Label(_) | EngValue::Text(_) | EngValue::Bytes(_) => {
                b.append_null();
            }
        },
        ColumnBuilder::Float64(b) => match eng.as_f64() {
            Some(v) => b.append_value(v),
            None => b.append_null(),
        },
        ColumnBuilder::Boolean(b) => match eng {
            EngValue::Bool(flag) => b.append_value(*flag),
            _ => b.append_null(),
        },
        ColumnBuilder::Binary(b) => match eng {
            EngValue::Bytes(bytes) => b.append_value(bytes.as_ref()),
            EngValue::Text(text) => b.append_value(text.as_bytes()),
            EngValue::Label(text) => b.append_value(text.as_bytes()),
            _ => b.append_null(),
        },
        ColumnBuilder::Utf8(b) => match eng {
            EngValue::Label(text) => b.append_value(text),
            EngValue::Text(text) => b.append_value(text.as_ref()),
            other => {
                scratch.clear();
                let _ = write!(scratch, "{other}");
                b.append_value(scratch.as_str());
            }
        },
    }
}

fn append_raw_value(builder: &mut ColumnBuilder, raw: &RawValue<'_>, scratch: &mut String) {
    match builder {
        ColumnBuilder::Int64(b) => match raw {
            RawValue::Signed(v) => b.append_value(*v),
            RawValue::Unsigned(v) => b.append_value(u64_to_i64(*v)),
            RawValue::Float(_) | RawValue::Bytes(_) => b.append_null(),
        },
        ColumnBuilder::Float64(b) => match raw.as_f64() {
            Some(v) => b.append_value(v),
            None => b.append_null(),
        },
        ColumnBuilder::Binary(b) => match raw {
            RawValue::Bytes(bytes) => b.append_value(bytes.as_ref()),
            RawValue::Unsigned(_) | RawValue::Signed(_) | RawValue::Float(_) => b.append_null(),
        },
        ColumnBuilder::Utf8(b) => {
            scratch.clear();
            let _ = write!(scratch, "{raw}");
            b.append_value(scratch.as_str());
        }
        ColumnBuilder::Boolean(b) => b.append_null(),
    }
}

fn append_utc_value(
    builder: &mut ColumnBuilder,
    epoch: &str,
    eng: &EngValue<'_, '_>,
    scratch: &mut String,
) {
    let ColumnBuilder::Utf8(b) = builder else {
        builder.append_null();
        return;
    };
    let Some(secs) = eng.as_f64() else {
        b.append_null();
        return;
    };
    scratch.clear();
    if xtce_decode::time::write_absolute_time_utc(scratch, epoch, secs) {
        b.append_value(scratch.as_str());
    } else {
        b.append_null();
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use arrow_array::{
        Array, BinaryArray, BooleanArray, Float64Array, Int64Array, RecordBatch, StringArray,
        UInt64Array,
    };
    use arrow_schema::DataType;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use xtce_decode::{Decoder, PacketIter};
    use xtce_model::XtceDb;

    use super::{BATCH_SIZE, ParquetSink};
    use crate::decode;
    use crate::pus::ECSS_PUS_XTCE_XML;
    use crate::sim::{self, Scenario};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_parquet_path(tag: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "xtce_cli_{tag}_{}_{id}.parquet",
            std::process::id()
        ))
    }

    fn read_all_batches(path: &Path) -> Vec<RecordBatch> {
        let file = File::open(path).expect("opens parquet file");
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .expect("reads parquet footer")
            .build()
            .expect("builds record batch reader");
        reader
            .collect::<Result<Vec<_>, _>>()
            .expect("reads record batches")
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exports_ecss_pus_multi_container_stream_with_typed_columns_and_nulls() {
        let db = XtceDb::from_xml(ECSS_PUS_XTCE_XML).expect("ECSS PUS XTCE parses");
        let decoder = Decoder::new(&db).expect("decoder builds");
        let stream = sim::generate_stream(Scenario::VoltageDrop, 24, 42);

        let out_path = temp_parquet_path("pus_voltage_drop");
        let mut sink =
            ParquetSink::create(&out_path, &db, &[], false).expect("creates parquet sink");

        for (packet_idx, framed) in PacketIter::new(&stream, 0).enumerate() {
            let space_pkt = framed.expect("valid CCSDS framing");
            let packet = decoder
                .decode(space_pkt.bytes())
                .expect("decodes PUS packet");
            sink.push_packet(packet_idx as u64, &packet)
                .expect("pushes row to parquet");
        }
        let stats = sink.finish().expect("finishes parquet file");
        assert!(stats.rows >= 24);
        assert!(stats.row_groups >= 1);

        let batches = read_all_batches(&out_path);
        let _ = std::fs::remove_file(&out_path);

        let total_rows: usize = batches.iter().map(RecordBatch::num_rows).sum();
        assert_eq!(total_rows as u64, stats.rows);

        let batch = &batches[0];
        let schema = batch.schema();
        assert_eq!(
            schema.field_with_name("packet_index").unwrap().data_type(),
            &DataType::UInt64
        );
        assert_eq!(
            schema.field_with_name("container").unwrap().data_type(),
            &DataType::Utf8
        );
        assert_eq!(
            schema.field_with_name("PUS_SERVICE").unwrap().data_type(),
            &DataType::Int64
        );
        assert_eq!(
            schema.field_with_name("OBC_VBUS_V").unwrap().data_type(),
            &DataType::Float64
        );
        assert_eq!(
            schema.field_with_name("OBC_TEMP_C").unwrap().data_type(),
            &DataType::Float64
        );
        assert_eq!(
            schema.field_with_name("OBC_MODE").unwrap().data_type(),
            &DataType::Utf8
        );
        assert_eq!(
            schema.field_with_name("EVENT_ID").unwrap().data_type(),
            &DataType::Int64
        );

        let indices = batch
            .column_by_name("packet_index")
            .unwrap()
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        let containers = batch
            .column_by_name("container")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let vbus = batch
            .column_by_name("OBC_VBUS_V")
            .unwrap()
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let mode = batch
            .column_by_name("OBC_MODE")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let event_id = batch
            .column_by_name("EVENT_ID")
            .unwrap()
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();

        let mut hk_count = 0usize;
        let mut anomaly_count = 0usize;
        let mut saw_nominal_voltage = false;
        let mut saw_voltage_drop = false;

        for row in 0..batch.num_rows() {
            assert_eq!(indices.value(row), row as u64);
            match containers.value(row) {
                "TM_3_25_ObcHousekeeping" => {
                    hk_count += 1;
                    assert!(!vbus.is_null(row), "HK row must carry OBC_VBUS_V");
                    assert!(!mode.is_null(row), "HK row must carry OBC_MODE");
                    assert!(event_id.is_null(row), "HK row must leave EVENT_ID null");
                    let v = vbus.value(row);
                    if v > 27.0 {
                        saw_nominal_voltage = true;
                        assert_eq!(mode.value(row), "NOMINAL");
                    } else if v < 23.0 {
                        saw_voltage_drop = true;
                        assert_eq!(mode.value(row), "SAFE");
                    }
                }
                "TM_5_2_EventLowAnomaly" => {
                    anomaly_count += 1;
                    assert!(!event_id.is_null(row), "TM[5,2] must carry EVENT_ID");
                    assert!(vbus.is_null(row), "TM[5,2] must leave OBC_VBUS_V null");
                    assert!(mode.is_null(row), "TM[5,2] must leave OBC_MODE null");
                }
                "TM_17_2_AreYouAliveReport" => {
                    assert!(vbus.is_null(row));
                    assert!(event_id.is_null(row));
                }
                other => panic!("unexpected PUS container: {other}"),
            }
        }

        assert!(hk_count >= 10);
        assert!(anomaly_count >= 1);
        assert!(saw_nominal_voltage);
        assert!(saw_voltage_drop);
    }

    #[test]
    fn exports_real_jpss_flight_downlink_via_decode_run_with_param_filter() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root_dir = manifest_dir
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let definition = root_dir.join("testdata/spp/jpss/jpss1_geolocation_xtce_v1.xml");
        let packets = root_dir.join("testdata/spp/jpss/J01_G011_LZ_2021-04-09T00-00-00Z_V01.DAT1");

        let out_path = temp_parquet_path("jpss_geo");
        let only = vec!["PKT_APID".to_owned(), "ADGPS*".to_owned()];

        decode::run(&decode::Options {
            definition: &definition,
            packets: &packets,
            root: None,
            skip_header_bytes: 0,
            limit: Some(50),
            only: &only,
            format: decode::Format::Parquet,
            out: Some(&out_path),
            show_raw: false,
            no_summary: true,
            tm_frame_len: None,
            tm_fecf: false,
            tm_vcid: None,
            aos_frame_len: None,
            aos_insert_zone: 0,
            aos_ocf: false,
            aos_fecf: false,
            aos_vcid: None,
            uslp: false,
            uslp_insert_zone: 0,
            uslp_fecf: false,
            uslp_vcid: None,
            uslp_map_id: None,
        })
        .expect("decodes JPSS downlink to parquet");

        let batches = read_all_batches(&out_path);
        let _ = std::fs::remove_file(&out_path);

        let total_rows: usize = batches.iter().map(RecordBatch::num_rows).sum();
        assert_eq!(total_rows, 50);

        let batch = &batches[0];
        let schema = batch.schema();
        let col_names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(
            col_names,
            vec![
                "packet_index",
                "container",
                "PKT_APID",
                "ADGPSPOSX",
                "ADGPSPOSY",
                "ADGPSPOSZ",
                "ADGPSVELX",
                "ADGPSVELY",
                "ADGPSVELZ",
            ]
        );

        let apid = batch
            .column_by_name("PKT_APID")
            .unwrap()
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        let pos_x = batch
            .column_by_name("ADGPSPOSX")
            .unwrap()
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let containers = batch
            .column_by_name("container")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        for row in 0..batch.num_rows() {
            assert_eq!(apid.value(row), 11);
            assert_eq!(containers.value(row), "JPSS_ATT_EPHEM");
            assert!(!pos_x.is_null(row));
            assert!(pos_x.value(row).is_finite());
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exports_absolute_time_utc_boolean_binary_string_and_raw_columns() {
        const ALL_TYPES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="RichMission" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:AbsoluteTimeParameterType name="EpochTimeT">
        <xtce:Encoding scale="0.5" offset="0.0">
          <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned">
            <xtce:DefaultCalibrator>
              <xtce:PolynomialCalibrator>
                <xtce:Term exponent="1" coefficient="0.5"/>
              </xtce:PolynomialCalibrator>
            </xtce:DefaultCalibrator>
          </xtce:IntegerDataEncoding>
        </xtce:Encoding>
        <xtce:ReferenceTime>
          <xtce:Epoch>2000-01-01T00:00:00Z</xtce:Epoch>
        </xtce:ReferenceTime>
      </xtce:AbsoluteTimeParameterType>
      <xtce:BooleanParameterType name="FlagT" zeroStringValue="OFF" oneStringValue="ON">
        <xtce:IntegerDataEncoding sizeInBits="8" encoding="unsigned"/>
      </xtce:BooleanParameterType>
      <xtce:IntegerParameterType name="ScaledVoltT" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned">
          <xtce:DefaultCalibrator>
            <xtce:PolynomialCalibrator>
              <xtce:Term exponent="1" coefficient="0.01"/>
            </xtce:PolynomialCalibrator>
          </xtce:DefaultCalibrator>
        </xtce:IntegerDataEncoding>
      </xtce:IntegerParameterType>
      <xtce:StringParameterType name="TagT">
        <xtce:StringDataEncoding encoding="UTF-8">
          <xtce:SizeInBits>
            <xtce:Fixed>
              <xtce:FixedValue>32</xtce:FixedValue>
            </xtce:Fixed>
          </xtce:SizeInBits>
        </xtce:StringDataEncoding>
      </xtce:StringParameterType>
      <xtce:BinaryParameterType name="PayloadT">
        <xtce:BinaryDataEncoding>
          <xtce:SizeInBits>
            <xtce:FixedValue>24</xtce:FixedValue>
          </xtce:SizeInBits>
        </xtce:BinaryDataEncoding>
      </xtce:BinaryParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="OBT" parameterTypeRef="EpochTimeT"/>
      <xtce:Parameter name="HEATER_ON" parameterTypeRef="FlagT"/>
      <xtce:Parameter name="VBUS" parameterTypeRef="ScaledVoltT"/>
      <xtce:Parameter name="TAG" parameterTypeRef="TagT"/>
      <xtce:Parameter name="RAW_BLOB" parameterTypeRef="PayloadT"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="OBT"/>
          <xtce:ParameterRefEntry parameterRef="HEATER_ON"/>
          <xtce:ParameterRefEntry parameterRef="VBUS"/>
          <xtce:ParameterRefEntry parameterRef="TAG"/>
          <xtce:ParameterRefEntry parameterRef="RAW_BLOB"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

        let db = XtceDb::from_xml(ALL_TYPES_XML).expect("parses rich XML");
        let decoder = Decoder::new(&db).expect("builds decoder");

        // OBT raw = 121 -> 60.5 s after 2000-01-01T00:00:00Z -> 2000-01-01T00:01:00.500Z
        // HEATER_ON = 1 -> true
        // VBUS raw = 2850 -> 28.50 V
        // TAG = "SAT1"
        // RAW_BLOB = [0xDE, 0xAD, 0xBE]
        let mut pkt0 = Vec::new();
        pkt0.extend_from_slice(&121u32.to_be_bytes());
        pkt0.push(1u8);
        pkt0.extend_from_slice(&2850u16.to_be_bytes());
        pkt0.extend_from_slice(b"SAT1");
        pkt0.extend_from_slice(&[0xDE, 0xAD, 0xBE]);

        let mut pkt1 = Vec::new();
        pkt1.extend_from_slice(&0u32.to_be_bytes());
        pkt1.push(0u8);
        pkt1.extend_from_slice(&2400u16.to_be_bytes());
        pkt1.extend_from_slice(b"SAT2");
        pkt1.extend_from_slice(&[0x01, 0x02, 0x03]);

        let out_path = temp_parquet_path("rich_types");
        let mut sink =
            ParquetSink::create(&out_path, &db, &[], true).expect("creates parquet sink");
        sink.push_packet(0, &decoder.decode(&pkt0).expect("pkt0"))
            .expect("push 0");
        sink.push_packet(1, &decoder.decode(&pkt1).expect("pkt1"))
            .expect("push 1");
        let stats = sink.finish().expect("finish");
        assert_eq!(stats.rows, 2);

        let batches = read_all_batches(&out_path);
        let _ = std::fs::remove_file(&out_path);
        let batch = &batches[0];

        let obt = batch
            .column_by_name("OBT")
            .unwrap()
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let obt_utc = batch
            .column_by_name("OBT_utc")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let obt_raw = batch
            .column_by_name("OBT_raw")
            .unwrap()
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        let heater = batch
            .column_by_name("HEATER_ON")
            .unwrap()
            .as_any()
            .downcast_ref::<BooleanArray>()
            .unwrap();
        let vbus = batch
            .column_by_name("VBUS")
            .unwrap()
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let vbus_raw = batch
            .column_by_name("VBUS_raw")
            .unwrap()
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        let tag = batch
            .column_by_name("TAG")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let blob = batch
            .column_by_name("RAW_BLOB")
            .unwrap()
            .as_any()
            .downcast_ref::<BinaryArray>()
            .unwrap();

        assert!((obt.value(0) - 60.5).abs() < 1e-9);
        assert_eq!(obt_utc.value(0), "2000-01-01T00:01:00.500Z");
        assert_eq!(obt_raw.value(0), 121);
        assert!(heater.value(0));
        assert!((vbus.value(0) - 28.5).abs() < 1e-9);
        assert_eq!(vbus_raw.value(0), 2850);
        assert_eq!(tag.value(0), "SAT1");
        assert_eq!(blob.value(0), &[0xDE, 0xAD, 0xBE]);

        assert!((obt.value(1) - 0.0).abs() < 1e-9);
        assert_eq!(obt_utc.value(1), "2000-01-01T00:00:00.000Z");
        assert!(!heater.value(1));
        assert!((vbus.value(1) - 24.0).abs() < 1e-9);
        assert_eq!(vbus_raw.value(1), 2400);
        assert_eq!(tag.value(1), "SAT2");
        assert_eq!(blob.value(1), &[0x01, 0x02, 0x03]);
    }

    #[test]
    fn streams_multiple_batches_beyond_batch_size() {
        const SIMPLE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<xtce:SpaceSystem name="StreamTest" xmlns:xtce="http://www.omg.org/spec/XTCE/20180204">
  <xtce:TelemetryMetaData>
    <xtce:ParameterTypeSet>
      <xtce:IntegerParameterType name="U32" signed="false">
        <xtce:IntegerDataEncoding sizeInBits="32" encoding="unsigned"/>
      </xtce:IntegerParameterType>
    </xtce:ParameterTypeSet>
    <xtce:ParameterSet>
      <xtce:Parameter name="COUNTER" parameterTypeRef="U32"/>
    </xtce:ParameterSet>
    <xtce:ContainerSet>
      <xtce:SequenceContainer name="CCSDSPacket">
        <xtce:EntryList>
          <xtce:ParameterRefEntry parameterRef="COUNTER"/>
        </xtce:EntryList>
      </xtce:SequenceContainer>
    </xtce:ContainerSet>
  </xtce:TelemetryMetaData>
</xtce:SpaceSystem>
"#;

        let db = XtceDb::from_xml(SIMPLE_XML).expect("parses simple XML");
        let decoder = Decoder::new(&db).expect("builds decoder");
        let out_path = temp_parquet_path("multi_batch");
        let mut sink = ParquetSink::create(&out_path, &db, &[], false).expect("creates sink");

        let total = BATCH_SIZE + 50;
        let mut raw_stream = Vec::with_capacity(total * 4);
        for i in 0..total {
            let val = u32::try_from(i).expect("fits in u32");
            raw_stream.extend_from_slice(&val.to_be_bytes());
        }
        let mut packet = decoder.new_packet(&raw_stream);
        for i in 0..total {
            let slice = &raw_stream[i * 4..(i + 1) * 4];
            decoder.decode_into(&mut packet, slice).expect("decodes");
            sink.push_packet(i as u64, &packet).expect("pushes");
        }
        let stats = sink.finish().expect("finishes");
        assert_eq!(stats.rows, total as u64);

        let batches = read_all_batches(&out_path);
        let _ = std::fs::remove_file(&out_path);

        let mut seen = 0u64;
        for batch in &batches {
            let indices = batch
                .column_by_name("packet_index")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let counters = batch
                .column_by_name("COUNTER")
                .unwrap()
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            for row in 0..batch.num_rows() {
                assert_eq!(indices.value(row), seen);
                assert_eq!(counters.value(row), i64::try_from(seen).expect("fits i64"));
                seen += 1;
            }
        }
        assert_eq!(seen, total as u64);
    }
}
