//! Decoded parameter values.
//!
//! XTCE separates the *raw* value — the bits as they appear in the packet, interpreted only
//! as far as the data encoding says — from the *engineering* value, which is the raw value
//! after calibration or enumeration lookup. Keeping both is not redundancy: a `Comparison`
//! in a restriction criterion may test either one, and differential testing against another
//! implementation is only meaningful if both are compared.

use std::borrow::Cow;
use std::fmt;

use xtce_model::{AlarmLevel, ContainerId, ParamId, XtceDb, intern::FxHashMap};

/// A value exactly as encoded in the packet.
#[derive(Clone, Debug, PartialEq)]
pub enum RawValue<'p> {
    /// An unsigned integer field.
    Unsigned(u64),
    /// A signed integer field.
    Signed(i64),
    /// A float field.
    Float(f64),
    /// A binary or string field. Borrowed from the packet when the read was byte-aligned.
    Bytes(Cow<'p, [u8]>),
}

/// A value after calibration, enumeration lookup or text decoding.
#[derive(Clone, Debug, PartialEq)]
pub enum EngValue<'db, 'p> {
    /// An uncalibrated unsigned integer.
    Unsigned(u64),
    /// An uncalibrated signed integer.
    Signed(i64),
    /// A float, either encoded as one or produced by a calibrator.
    Float(f64),
    /// A boolean parameter's value.
    Bool(bool),
    /// An enumeration label, borrowed from the definition.
    Label(&'db str),
    /// Text decoded from the packet.
    Text(Cow<'p, str>),
    /// Binary data.
    Bytes(Cow<'p, [u8]>),
}

impl RawValue<'_> {
    /// The value as an integer, when it is one.
    #[must_use]
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Unsigned(value) => Some(i128::from(*value)),
            Self::Signed(value) => Some(i128::from(*value)),
            Self::Float(_) | Self::Bytes(_) => None,
        }
    }

    /// The value as a float, when it is numeric.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Unsigned(value) => Some(*value as f64),
            Self::Signed(value) => Some(*value as f64),
            Self::Float(value) => Some(*value),
            Self::Bytes(_) => None,
        }
    }
}

impl EngValue<'_, '_> {
    /// The value as an integer, when it is one.
    ///
    /// Booleans convert to 0 and 1, matching XTCE's definition of a boolean as a restricted
    /// enumeration over an integer encoding.
    #[must_use]
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Unsigned(value) => Some(i128::from(*value)),
            Self::Signed(value) => Some(i128::from(*value)),
            Self::Bool(value) => Some(i128::from(*value)),
            Self::Float(_) | Self::Label(_) | Self::Text(_) | Self::Bytes(_) => None,
        }
    }

    /// The value as a float, when it is numeric.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Unsigned(value) => Some(*value as f64),
            Self::Signed(value) => Some(*value as f64),
            Self::Float(value) => Some(*value),
            Self::Bool(value) => Some(f64::from(u8::from(*value))),
            Self::Label(_) | Self::Text(_) | Self::Bytes(_) => None,
        }
    }

    /// The value as text, when it is textual.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Label(text) => Some(text),
            Self::Text(text) => Some(text),
            _ => None,
        }
    }
}

impl fmt::Display for RawValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(value) => write!(f, "{value}"),
            Self::Signed(value) => write!(f, "{value}"),
            Self::Float(value) => write!(f, "{value}"),
            Self::Bytes(bytes) => write_hex(f, bytes),
        }
    }
}

impl fmt::Display for EngValue<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(value) => write!(f, "{value}"),
            Self::Signed(value) => write!(f, "{value}"),
            Self::Float(value) => write!(f, "{value}"),
            Self::Bool(value) => write!(f, "{value}"),
            Self::Label(text) => write!(f, "{text}"),
            Self::Text(text) => write!(f, "{text}"),
            Self::Bytes(bytes) => write_hex(f, bytes),
        }
    }
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    const PREVIEW: usize = 16;
    for byte in bytes.iter().take(PREVIEW) {
        write!(f, "{byte:02x}")?;
    }
    if bytes.len() > PREVIEW {
        write!(f, "… ({} bytes)", bytes.len())?;
    }
    Ok(())
}

/// One decoded parameter: which parameter, and both of its values.
#[derive(Clone, Debug)]
pub struct ParameterValue<'db, 'p> {
    /// The parameter this value belongs to.
    pub parameter: ParamId,
    /// The bits as they appeared in the packet.
    pub raw: RawValue<'p>,
    /// The value after calibration or lookup.
    pub eng: EngValue<'db, 'p>,
    /// Bit offset of the field within the packet.
    pub bit_offset: usize,
    /// Width of the field, in bits.
    pub bit_width: usize,
}

impl ParameterValue<'_, '_> {
    /// Returns `true` if this decoded value satisfies the parameter type's `<ValidRangeSet>`,
    /// or if the type declares no valid range constraints.
    #[must_use]
    pub fn is_within_valid_range(&self, db: &XtceDb) -> bool {
        let Some(ty) = db.type_of(self.parameter) else {
            return true;
        };
        let Some(valid_range) = ty.valid_range.as_ref() else {
            return true;
        };
        let sample = if valid_range.applies_to_calibrated {
            self.eng.as_f64().or_else(|| self.raw.as_f64())
        } else {
            self.raw.as_f64()
        };
        sample.is_none_or(|val| valid_range.is_valid(val))
    }

    /// Evaluates the parameter type's `<DefaultAlarm><StaticAlarmRanges>` thresholds against
    /// this decoded value.
    #[must_use]
    pub fn alarm_level(&self, db: &XtceDb) -> AlarmLevel {
        let Some(ty) = db.type_of(self.parameter) else {
            return AlarmLevel::Normal;
        };
        let Some(alarms) = ty.default_alarm.as_ref() else {
            return AlarmLevel::Normal;
        };
        let Some(sample) = self.eng.as_f64().or_else(|| self.raw.as_f64()) else {
            return AlarmLevel::Normal;
        };
        alarms.evaluate(sample)
    }
}

/// The result of decoding one packet.
///
/// Values are kept in decode order. If a parameter is decoded more than once — which an
/// entry list can do — the later value replaces the earlier one in place, so the packet
/// reads as a map with stable ordering, exactly as the reference implementation's dict does.
pub struct DecodedPacket<'db, 'p> {
    db: &'db XtceDb,
    data: &'p [u8],
    values: Vec<ParameterValue<'db, 'p>>,
    slots: FxHashMap<ParamId, u32>,
    container: ContainerId,
    bits_consumed: usize,
}

impl<'db, 'p> DecodedPacket<'db, 'p> {
    pub(crate) fn with_capacity(
        db: &'db XtceDb,
        data: &'p [u8],
        container: ContainerId,
        capacity: usize,
    ) -> Self {
        Self {
            db,
            data,
            values: Vec::with_capacity(capacity),
            slots: FxHashMap::with_capacity_and_hasher(
                capacity,
                std::hash::BuildHasherDefault::default(),
            ),
            container,
            bits_consumed: 0,
        }
    }

    /// Empties the packet for reuse, keeping its allocations.
    ///
    /// This is what makes [`crate::Decoder::decode_into`] allocation-free after the first
    /// packet: decoding a stream otherwise allocates a `Vec` and a table per packet, and a
    /// large container regrows both several times on the way.
    pub(crate) fn reset(&mut self, data: &'p [u8], container: ContainerId) {
        self.values.clear();
        self.slots.clear();
        self.data = data;
        self.container = container;
        self.bits_consumed = 0;
    }

    pub(crate) fn insert(&mut self, value: ParameterValue<'db, 'p>) {
        if let Some(index) = self.slots.get(&value.parameter).copied() {
            if let Some(slot) = self.values.get_mut(index as usize) {
                *slot = value;
            }
        } else {
            let index = u32::try_from(self.values.len()).unwrap_or(u32::MAX);
            self.slots.insert(value.parameter, index);
            self.values.push(value);
        }
    }

    pub(crate) fn set_container(&mut self, container: ContainerId) {
        self.container = container;
    }

    pub(crate) fn set_bits_consumed(&mut self, bits: usize) {
        self.bits_consumed = bits;
    }

    /// The database this packet was decoded against.
    #[must_use]
    pub fn db(&self) -> &'db XtceDb {
        self.db
    }

    /// The packet bytes.
    #[must_use]
    pub fn data(&self) -> &'p [u8] {
        self.data
    }

    /// The most derived container that matched.
    #[must_use]
    pub fn container(&self) -> ContainerId {
        self.container
    }

    /// Bits consumed by the entry lists that ran.
    #[must_use]
    pub fn bits_consumed(&self) -> usize {
        self.bits_consumed
    }

    /// Bits in the packet that no entry claimed.
    ///
    /// Non-zero is not an error — the reference implementation only warns — but it usually
    /// means the definition and the packet disagree, so it is worth surfacing.
    #[must_use]
    pub fn trailing_bits(&self) -> isize {
        self.data.len() as isize * 8 - self.bits_consumed as isize
    }

    /// Decoded values, in decode order.
    #[must_use]
    pub fn values(&self) -> &[ParameterValue<'db, 'p>] {
        &self.values
    }

    /// Number of decoded parameters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether nothing was decoded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// A decoded value by parameter id.
    #[must_use]
    pub fn get(&self, parameter: ParamId) -> Option<&ParameterValue<'db, 'p>> {
        let index = self.slots.get(&parameter).copied()?;
        self.values.get(index as usize)
    }

    /// A decoded value by parameter name.
    #[must_use]
    pub fn get_by_name(&self, name: &str) -> Option<&ParameterValue<'db, 'p>> {
        self.get(self.db.find_parameter(name)?)
    }

    /// Iterates `(name, value)` pairs in decode order.
    pub fn iter_named(&self) -> impl Iterator<Item = (&'db str, &ParameterValue<'db, 'p>)> {
        self.values.iter().map(move |value| {
            let name = self
                .db
                .parameter(value.parameter)
                .map_or("?", |parameter| self.db.name(parameter.name));
            (name, value)
        })
    }
}

impl fmt::Debug for DecodedPacket<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedPacket")
            .field("container", &self.container)
            .field("values", &self.values.len())
            .field("bits_consumed", &self.bits_consumed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use xtce_model::{AlarmLevel, XtceDb};

    use crate::Decoder;

    const ALARM_XML: &str = r#"<xtce:SpaceSystem xmlns:xtce="http://www.omg.org/spec/XTCE/20180204" name="Sat">
      <xtce:TelemetryMetaData>
        <xtce:ParameterTypeSet>
          <xtce:IntegerParameterType name="BusVoltageType">
            <xtce:IntegerDataEncoding sizeInBits="16" encoding="unsigned">
              <xtce:DefaultCalibrator>
                <xtce:PolynomialCalibrator>
                  <xtce:Term exponent="1" coefficient="0.001"/>
                </xtce:PolynomialCalibrator>
              </xtce:DefaultCalibrator>
            </xtce:IntegerDataEncoding>
            <xtce:ValidRangeSet validRangeAppliesToCalibrated="true">
              <xtce:ValidRange minInclusive="18.0" maxInclusive="34.0"/>
            </xtce:ValidRangeSet>
            <xtce:DefaultAlarm>
              <xtce:StaticAlarmRanges>
                <xtce:WatchRange minInclusive="26.0" maxInclusive="29.5"/>
                <xtce:WarningRange minInclusive="24.5" maxInclusive="30.5"/>
                <xtce:CriticalRange minInclusive="22.0" maxInclusive="32.0"/>
                <xtce:SevereRange minInclusive="20.0" maxInclusive="33.0"/>
              </xtce:StaticAlarmRanges>
            </xtce:DefaultAlarm>
          </xtce:IntegerParameterType>
        </xtce:ParameterTypeSet>
        <xtce:ParameterSet>
          <xtce:Parameter name="VBUS" parameterTypeRef="BusVoltageType"/>
        </xtce:ParameterSet>
        <xtce:ContainerSet>
          <xtce:SequenceContainer name="Pkt">
            <xtce:EntryList>
              <xtce:ParameterRefEntry parameterRef="VBUS"/>
            </xtce:EntryList>
          </xtce:SequenceContainer>
        </xtce:ContainerSet>
      </xtce:TelemetryMetaData>
    </xtce:SpaceSystem>"#;

    #[test]
    fn evaluates_valid_range_and_static_alarm_levels() {
        let db = XtceDb::from_xml(ALARM_XML).expect("loads xml");
        let decoder = Decoder::new(&db).expect("decoder");

        // 28000 mV -> 28.0 V (Normal, valid)
        let bytes_ok = 28_000_u16.to_be_bytes();
        let pkt_ok = decoder.decode(&bytes_ok).expect("decodes");
        let v_ok = pkt_ok.get_by_name("VBUS").expect("VBUS");
        assert!(v_ok.is_within_valid_range(&db));
        assert_eq!(v_ok.alarm_level(&db), AlarmLevel::Normal);

        // 25000 mV -> 25.0 V (Watch: outside [26.0, 29.5], inside Warning [24.5, 30.5])
        let bytes_watch = 25_000_u16.to_be_bytes();
        let pkt_watch = decoder.decode(&bytes_watch).expect("decodes");
        let v_watch = pkt_watch.get_by_name("VBUS").expect("VBUS");
        assert!(v_watch.is_within_valid_range(&db));
        assert_eq!(v_watch.alarm_level(&db), AlarmLevel::Watch);

        // 23000 mV -> 23.0 V (Warning: outside [24.5, 30.5], inside Critical [22.0, 32.0])
        let bytes_warn = 23_000_u16.to_be_bytes();
        let pkt_warn = decoder.decode(&bytes_warn).expect("decodes");
        assert_eq!(
            pkt_warn.get_by_name("VBUS").expect("VBUS").alarm_level(&db),
            AlarmLevel::Warning
        );

        // 21000 mV -> 21.0 V (Critical: outside [22.0, 32.0], inside Severe [20.0, 33.0])
        let bytes_crit = 21_000_u16.to_be_bytes();
        let pkt_crit = decoder.decode(&bytes_crit).expect("decodes");
        assert_eq!(
            pkt_crit.get_by_name("VBUS").expect("VBUS").alarm_level(&db),
            AlarmLevel::Critical
        );

        // 15000 mV -> 15.0 V (Severe + out of valid range [18.0, 34.0])
        let bytes_sev = 15_000_u16.to_be_bytes();
        let pkt_sev = decoder.decode(&bytes_sev).expect("decodes");
        let v_sev = pkt_sev.get_by_name("VBUS").expect("VBUS");
        assert!(!v_sev.is_within_valid_range(&db));
        assert_eq!(v_sev.alarm_level(&db), AlarmLevel::Severe);
    }
}
