//! Parameter types, data encodings and calibrators.

use crate::ids::{ParamId, TypeId};
use crate::intern::NameId;

/// A `<xtce:*ParameterType>` definition.
#[derive(Clone, Debug)]
pub struct ParameterType {
    /// Type name as written, e.g. `MSN__PARAM_Type`.
    pub name: NameId,
    /// Fully qualified name, e.g. `/Root/MSN__PARAM_Type`.
    pub qualified_name: NameId,
    /// The space system that owns this definition.
    pub space_system: crate::ids::SpaceSystemId,
    /// Engineering units, if declared. XTCE permits compound units, hence a list.
    pub units: Vec<NameId>,
    /// What kind of value this type produces.
    pub kind: TypeKind,
    /// How the value is laid out in the packet.
    pub encoding: DataEncoding,
    /// Optional `<ValidRangeSet>` constraining legal numeric values.
    pub valid_range: Option<ValidRangeSet>,
    /// Optional `<DefaultAlarm><StaticAlarmRanges>` thresholds for monitoring telemetry.
    pub default_alarm: Option<AlarmRanges>,
}

impl ParameterType {
    /// Number of bits this type occupies, when that is fixed at load time.
    ///
    /// `None` means the width depends on packet content — a dynamically sized binary or
    /// string field — and can only be known while decoding.
    #[must_use]
    pub fn fixed_size_in_bits(&self) -> Option<u32> {
        self.encoding.fixed_size_in_bits()
    }
}

/// The semantic family of a parameter type.
#[derive(Clone, Debug)]
pub enum TypeKind {
    /// `IntegerParameterType`.
    Integer,
    /// `FloatParameterType`.
    Float,
    /// `StringParameterType`.
    String,
    /// `BinaryParameterType`.
    Binary,
    /// `BooleanParameterType`.
    ///
    /// XTCE calls this "a restricted form of enumeration", and the reference
    /// implementation derives truthiness from the *raw* value, ignoring the label
    /// attributes. The labels are kept here so callers can render them; see
    /// [`crate::XtceDb::boolean_label`].
    Boolean {
        /// Label for the false value, from `zeroStringValue`.
        zero_label: Option<NameId>,
        /// Label for the true value, from `oneStringValue`.
        one_label: Option<NameId>,
    },
    /// `EnumeratedParameterType`.
    Enumerated(EnumerationList),
    /// `AbsoluteTimeParameterType`.
    AbsoluteTime {
        /// `ReferenceTime/Epoch`, verbatim.
        epoch: Option<NameId>,
        /// `ReferenceTime/OffsetFrom/@parameterRef`, resolved.
        offset_from: Option<ParamId>,
    },
    /// `RelativeTimeParameterType`.
    RelativeTime,
    /// `AggregateParameterType`: a record, "analogous to a C-struct".
    ///
    /// Like an array, a parameter of this type never reaches a decoder: the container entry
    /// naming it is expanded at load time into one synthetic parameter per member. XTCE says
    /// the members are "ordered and contiguous … (packed)" and addressed "by the dot syntax
    /// similar to C such as `P.voltage`", so that is what the expansion produces.
    Aggregate {
        /// Members in document order, which is the order they occupy in the packet.
        members: Vec<AggregateMember>,
    },
    /// `ArrayParameterType`: a repetition of one element type.
    ///
    /// A parameter of this type never reaches a decoder. The container entry that names it is
    /// expanded at load time into one synthetic parameter per index, each of the element
    /// type, so everything downstream sees ordinary fields — see `XtceDb::array_element_of`.
    /// The type is kept because `xtce info` reports it and because the expansion needs it.
    Array {
        /// The type each element has.
        element: TypeId,
        /// One entry per dimension, outermost first. XTCE writes `Array[1st][2nd][last]` and
        /// says the last dimension varies fastest, so the layout is row-major.
        dimensions: Vec<ArrayDimension>,
    },
    /// A parameter type this crate models structurally but cannot decode.
    ///
    /// Loading succeeds; decoding a parameter of this type reports
    /// `XtceError::Unsupported` naming the element below.
    Unsupported {
        /// The element name that put this type out of scope.
        element: NameId,
    },
}

impl TypeKind {
    /// A short, stable name for reporting, e.g. in `xtce info`.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Float => "float",
            Self::String => "string",
            Self::Binary => "binary",
            Self::Boolean { .. } => "boolean",
            Self::Enumerated(_) => "enumerated",
            Self::AbsoluteTime { .. } => "absolute-time",
            Self::RelativeTime => "relative-time",
            Self::Array { .. } => "array",
            Self::Aggregate { .. } => "aggregate",
            Self::Unsupported { .. } => "unsupported",
        }
    }
}

/// One `<xtce:Member>` of an aggregate.
#[derive(Clone, Copy, Debug)]
pub struct AggregateMember {
    /// The member's name, which becomes the part after the dot.
    pub name: NameId,
    /// The type the member has.
    pub type_id: TypeId,
}

/// One `<xtce:Dimension>` of an array, as a pair of inclusive zero-based indices.
///
/// XTCE 1.2 §4.3.2.4.2: "For partial entries of an array, the starting and ending index for
/// each dimension … Indexes are zero based." Both ends are inclusive, so a dimension of
/// `0..=4` has five elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArrayDimension {
    /// `StartingIndex`, zero-based and inclusive.
    pub start: i64,
    /// `EndingIndex`, zero-based and inclusive.
    pub end: i64,
}

impl ArrayDimension {
    /// How many elements the dimension spans, or `None` if it runs backwards.
    #[must_use]
    pub fn len(&self) -> Option<usize> {
        // `try_from` rather than a cast: the sign is exactly what makes a backwards
        // dimension unusable, so losing it here would turn one into a plausible length.
        let span = self.end.checked_sub(self.start)?;
        usize::try_from(span).ok()?.checked_add(1)
    }

    /// Whether the dimension spans nothing, which XTCE cannot express but a file can say.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len().is_none()
    }
}

/// The `<xtce:EnumerationList>` of an enumerated parameter type.
///
/// Entries are stored sorted by `value` so that lookup is a binary search rather than a
/// linear scan; enumerations in real databases reach several hundred entries.
#[derive(Clone, Debug, Default)]
pub struct EnumerationList {
    entries: Vec<Enumeration>,
}

/// One `<xtce:Enumeration>`.
#[derive(Clone, Copy, Debug)]
pub struct Enumeration {
    /// The raw encoded value this label applies to.
    pub value: i128,
    /// Inclusive upper bound, from `maxValue`; equal to `value` for a point entry.
    pub max_value: i128,
    /// The label.
    pub label: NameId,
}

impl EnumerationList {
    /// Builds a list from unsorted entries.
    #[must_use]
    pub fn new(mut entries: Vec<Enumeration>) -> Self {
        entries.sort_unstable_by_key(|entry| entry.value);
        Self { entries }
    }

    /// All entries, ordered by value.
    #[must_use]
    pub fn entries(&self) -> &[Enumeration] {
        &self.entries
    }

    /// The label covering `value`, if any.
    ///
    /// Ranged entries (`maxValue`) are honoured, so a value inside `value..=max_value`
    /// matches.
    #[must_use]
    pub fn label_for(&self, value: i128) -> Option<NameId> {
        // `partition_point` finds the last entry whose `value` is <= the query; ranged
        // entries then need only that one bound check.
        let idx = self.entries.partition_point(|entry| entry.value <= value);
        let candidate = self.entries.get(idx.checked_sub(1)?)?;
        (value <= candidate.max_value).then_some(candidate.label)
    }
}

/// Byte order of a multi-byte encoded value.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ByteOrder {
    /// `mostSignificantByteFirst` — big-endian, the CCSDS default.
    #[default]
    MostSignificantFirst,
    /// `leastSignificantByteFirst` — little-endian.
    LeastSignificantFirst,
}

/// How a value is laid out in the packet.
#[derive(Clone, Debug)]
pub enum DataEncoding {
    /// `<xtce:IntegerDataEncoding>`.
    Integer(IntegerEncoding),
    /// `<xtce:FloatDataEncoding>`.
    Float(FloatEncoding),
    /// `<xtce:StringDataEncoding>`.
    String(StringEncoding),
    /// `<xtce:BinaryDataEncoding>`.
    Binary(BinaryEncoding),
    /// No usable encoding was found under the parameter type.
    None,
}

impl DataEncoding {
    /// Width in bits when fixed at load time.
    #[must_use]
    pub fn fixed_size_in_bits(&self) -> Option<u32> {
        match self {
            Self::Integer(encoding) => Some(encoding.size_in_bits),
            Self::Float(encoding) => Some(encoding.size_in_bits),
            Self::String(encoding) => encoding.raw_size.fixed(),
            Self::Binary(encoding) => encoding.size.fixed(),
            Self::None => None,
        }
    }

    /// The default calibrator, if the encoding supports calibration and declares one.
    #[must_use]
    pub fn default_calibrator(&self) -> Option<&Calibrator> {
        match self {
            Self::Integer(encoding) => encoding.default_calibrator.as_ref(),
            Self::Float(encoding) => encoding.default_calibrator.as_ref(),
            Self::String(_) | Self::Binary(_) | Self::None => None,
        }
    }

    /// Context calibrators, in document order.
    #[must_use]
    pub fn context_calibrators(&self) -> &[ContextCalibrator] {
        match self {
            Self::Integer(encoding) => &encoding.context_calibrators,
            Self::Float(encoding) => &encoding.context_calibrators,
            Self::String(_) | Self::Binary(_) | Self::None => &[],
        }
    }
}

/// Integer encodings defined by XTCE 4.3.2.2.5.6.2.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IntegerCoding {
    /// `unsigned`.
    #[default]
    Unsigned,
    /// `twosComplement`, plus the misspelling `twosCompliment` and the informal `signed`,
    /// both of which occur in shipped mission databases and are accepted by the reference
    /// implementation.
    TwosComplement,
    /// `signMagnitude`: the top bit is the sign, the rest is magnitude.
    SignMagnitude,
    /// `onesComplement`.
    OnesComplement,
}

/// `<xtce:IntegerDataEncoding>`.
#[derive(Clone, Debug)]
pub struct IntegerEncoding {
    /// Field width in bits, 1..=64.
    pub size_in_bits: u32,
    /// How the bits map to an integer.
    pub coding: IntegerCoding,
    /// Byte order for widths above one byte.
    pub byte_order: ByteOrder,
    /// Calibrator applied when no context calibrator matches.
    pub default_calibrator: Option<Calibrator>,
    /// Conditional calibrators, evaluated in document order.
    pub context_calibrators: Vec<ContextCalibrator>,
}

/// Float encodings.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum FloatCoding {
    /// `IEEE754` / `IEEE754_1985`, at 16, 32 or 64 bits.
    #[default]
    Ieee754,
    /// `MILSTD_1750A`, always 32 bits.
    MilStd1750A,
}

/// `<xtce:FloatDataEncoding>`.
#[derive(Clone, Debug)]
pub struct FloatEncoding {
    /// Field width in bits.
    pub size_in_bits: u32,
    /// Which float format the bits are in.
    pub coding: FloatCoding,
    /// Byte order.
    pub byte_order: ByteOrder,
    /// Calibrator applied when no context calibrator matches.
    pub default_calibrator: Option<Calibrator>,
    /// Conditional calibrators, evaluated in document order.
    pub context_calibrators: Vec<ContextCalibrator>,
}

/// Character sets XTCE allows for string data.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Charset {
    /// `UTF-8`, the XTCE default.
    #[default]
    Utf8,
    /// `US-ASCII`.
    UsAscii,
    /// `ISO-8859-1` (Latin-1).
    Iso8859_1,
    /// `Windows-1252`.
    Windows1252,
    /// `UTF-16`, `UTF-16BE` or `UTF-16LE`; endianness is carried separately.
    Utf16,
    /// `UTF-32`, `UTF-32BE` or `UTF-32LE`.
    Utf32,
}

impl Charset {
    /// Bytes per code unit.
    #[must_use]
    pub const fn code_unit_bytes(self) -> usize {
        match self {
            Self::Utf8 | Self::UsAscii | Self::Iso8859_1 | Self::Windows1252 => 1,
            Self::Utf16 => 2,
            Self::Utf32 => 4,
        }
    }
}

/// How the *derived* string is delimited inside its raw buffer.
#[derive(Clone, Debug, Default)]
pub enum StringDelimiter {
    /// The whole raw buffer is the string.
    #[default]
    WholeBuffer,
    /// The string ends at the first occurrence of these bytes.
    TerminationChar(Vec<u8>),
    /// The buffer starts with an integer of this many bits giving the string length in bits.
    LeadingSize {
        /// Width of the length prefix, in bits.
        size_in_bits: u32,
    },
}

/// `<xtce:StringDataEncoding>`.
#[derive(Clone, Debug)]
pub struct StringEncoding {
    /// Character set of the decoded text.
    pub charset: Charset,
    /// Byte order, relevant for UTF-16 and UTF-32.
    pub byte_order: ByteOrder,
    /// Size of the raw buffer, including any terminator or length prefix.
    pub raw_size: SizeSpec,
    /// How to find the string inside the raw buffer.
    pub delimiter: StringDelimiter,
}

/// `<xtce:BinaryDataEncoding>`.
#[derive(Clone, Debug)]
pub struct BinaryEncoding {
    /// Size of the binary field.
    pub size: SizeSpec,
}

/// How a variable-width field's size is determined.
#[derive(Clone, Debug)]
pub enum SizeSpec {
    /// A literal bit count from `SizeInBits/FixedValue`.
    Fixed(u32),
    /// A bit count read from another parameter, per `SizeInBits/DynamicValue`.
    Dynamic {
        /// The parameter holding the size.
        parameter: ParamId,
        /// Whether to read its calibrated or raw value.
        use_calibrated: bool,
        /// Optional `slope`/`intercept` conversion, typically bytes to bits.
        adjustment: Option<LinearAdjustment>,
    },
    /// A bit count chosen by the first matching entry of a `DiscreteLookupList`.
    DiscreteLookup(Vec<DiscreteLookup>),
    /// The size could not be modelled; decoding such a field reports the element below.
    Unsupported {
        /// The element that put the size out of scope.
        element: NameId,
    },
}

impl SizeSpec {
    /// The bit count, when it is fixed at load time.
    #[must_use]
    pub const fn fixed(&self) -> Option<u32> {
        match self {
            Self::Fixed(bits) => Some(*bits),
            _ => None,
        }
    }
}

/// `<xtce:LinearAdjustment>`: `slope * x + intercept`.
#[derive(Clone, Copy, Debug)]
pub struct LinearAdjustment {
    /// Multiplier.
    pub slope: f64,
    /// Additive term.
    pub intercept: f64,
}

impl LinearAdjustment {
    /// Applies the adjustment.
    #[must_use]
    pub fn apply(self, value: f64) -> f64 {
        self.slope * value + self.intercept
    }
}

/// One `<xtce:DiscreteLookup>`: a value returned when all its criteria hold.
#[derive(Clone, Debug)]
pub struct DiscreteLookup {
    /// Criteria that must all hold.
    pub criteria: Vec<crate::containers::MatchCriteria>,
    /// The value produced when they do.
    pub value: i64,
}

/// A calibrator converting a raw encoded value into an engineering value.
#[derive(Clone, Debug)]
pub enum Calibrator {
    /// `<xtce:PolynomialCalibrator>`.
    ///
    /// Terms are kept in document order, not sorted by exponent: floating-point addition is
    /// not associative, and the differential tests compare against a reference that
    /// accumulates in document order.
    Polynomial(Vec<PolynomialTerm>),
    /// `<xtce:SplineCalibrator>`.
    Spline(Spline),
    /// `<xtce:MathOperationCalibrator>` (Reverse Polish Notation stack expression).
    MathOperation(Vec<MathOperationElement>),
    /// A calibrator kind outside this crate's scope, e.g. `CustomAlgorithm`.
    Unsupported {
        /// The element that put the calibrator out of scope.
        element: NameId,
    },
}

/// One element of an XTCE `<MathOperationCalibrator>` RPN expression.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MathOperationElement {
    /// `<ValueOperand>`: push a numeric constant onto the RPN stack.
    Value(f64),
    /// `<ThisParameterOperand/>`: push the raw parameter value onto the RPN stack.
    ThisParameter,
    /// `<Operator>`: apply an RPN operator to the top of the stack.
    Operator(MathOp),
}

/// RPN operators defined by OMG XTCE 1.2 `<MathOperationCalibrator>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MathOp {
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Mod,
    /// `^` or `y^x`
    Pow,
    /// `ln` (natural logarithm)
    Ln,
    /// `log` (base-10 logarithm)
    Log10,
    /// `e^x` or `exp`
    Exp,
    /// `sqrt`
    Sqrt,
    /// `abs`
    Abs,
    /// `sin`
    Sin,
    /// `cos`
    Cos,
    /// `tan`
    Tan,
    /// `asin`
    Asin,
    /// `acos`
    Acos,
    /// `atan`
    Atan,
    /// `min`
    Min,
    /// `max`
    Max,
    /// `swap` (swap top two stack entries)
    Swap,
    /// `dup` (duplicate top stack entry)
    Dup,
    /// `pop` (discard top stack entry)
    Pop,
    /// `+/-` or `neg` (negate top stack entry)
    Neg,
}

impl MathOp {
    /// Parses an XTCE `<Operator>` text token into a [`MathOp`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim() {
            "+" => Self::Add,
            "-" => Self::Sub,
            "*" => Self::Mul,
            "/" => Self::Div,
            "%" => Self::Mod,
            "^" | "y^x" => Self::Pow,
            "ln" => Self::Ln,
            "log" | "log10" => Self::Log10,
            "e^x" | "exp" => Self::Exp,
            "sqrt" => Self::Sqrt,
            "abs" => Self::Abs,
            "sin" => Self::Sin,
            "cos" => Self::Cos,
            "tan" => Self::Tan,
            "asin" => Self::Asin,
            "acos" => Self::Acos,
            "atan" => Self::Atan,
            "min" => Self::Min,
            "max" => Self::Max,
            "swap" => Self::Swap,
            "dup" => Self::Dup,
            "pop" => Self::Pop,
            "+/-" | "neg" => Self::Neg,
            _ => return None,
        })
    }
}

/// One `<xtce:Term>` of a polynomial calibrator.
#[derive(Clone, Copy, Debug)]
pub struct PolynomialTerm {
    /// Multiplier.
    pub coefficient: f64,
    /// Power of the raw value.
    pub exponent: i32,
}

/// `<xtce:SplineCalibrator>`.
#[derive(Clone, Debug)]
pub struct Spline {
    /// 0 for nearest-lower-point, 1 for linear interpolation.
    pub order: u8,
    /// Points sorted by raw value.
    pub points: Vec<SplinePoint>,
    /// Whether queries outside the point range are extrapolated instead of rejected.
    pub extrapolate: bool,
}

/// One `<xtce:SplinePoint>`.
#[derive(Clone, Copy, Debug)]
pub struct SplinePoint {
    /// Raw value.
    pub raw: f64,
    /// Calibrated value.
    pub calibrated: f64,
}

/// `<xtce:ContextCalibrator>`: a calibrator gated on other parameter values.
#[derive(Clone, Debug)]
pub struct ContextCalibrator {
    /// Criteria that must all hold for this calibrator to apply.
    pub criteria: Vec<crate::containers::MatchCriteria>,
    /// The calibrator to apply.
    pub calibrator: Calibrator,
}

/// A `<xtce:Parameter>` definition.
#[derive(Clone, Debug)]
pub struct Parameter {
    /// Parameter name as written.
    pub name: NameId,
    /// Fully qualified name.
    pub qualified_name: NameId,
    /// The space system that owns this definition.
    pub space_system: crate::ids::SpaceSystemId,
    /// The parameter's type.
    pub type_id: TypeId,
    /// `shortDescription`, if present.
    pub short_description: Option<NameId>,
    /// `<LongDescription>`, if present.
    pub long_description: Option<NameId>,
    /// `initialValue`, verbatim, if present.
    pub initial_value: Option<NameId>,
}

/// A numeric interval defined by inclusive and/or exclusive bounds (`<ValidRange>`, `<*Range>`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NumericRange {
    /// Inclusive lower bound (`minInclusive`).
    pub min_inclusive: Option<f64>,
    /// Inclusive upper bound (`maxInclusive`).
    pub max_inclusive: Option<f64>,
    /// Exclusive lower bound (`minExclusive`).
    pub min_exclusive: Option<f64>,
    /// Exclusive upper bound (`maxExclusive`).
    pub max_exclusive: Option<f64>,
}

impl NumericRange {
    /// Returns `true` if no bound is specified on this range.
    #[must_use]
    pub const fn is_unbounded(&self) -> bool {
        self.min_inclusive.is_none()
            && self.max_inclusive.is_none()
            && self.min_exclusive.is_none()
            && self.max_exclusive.is_none()
    }

    /// Returns `true` if `value` lies within every specified bound of this range.
    #[must_use]
    pub fn contains(&self, value: f64) -> bool {
        if value.is_nan() {
            return false;
        }
        if let Some(min) = self.min_inclusive {
            if value < min {
                return false;
            }
        }
        if let Some(max) = self.max_inclusive {
            if value > max {
                return false;
            }
        }
        if let Some(min) = self.min_exclusive {
            if value <= min {
                return false;
            }
        }
        if let Some(max) = self.max_exclusive {
            if value >= max {
                return false;
            }
        }
        true
    }

    /// Returns `true` when the lower bound exceeds the upper bound (impossible interval).
    #[must_use]
    pub fn is_inverted(&self) -> bool {
        if let (Some(min), Some(max)) = (self.min_inclusive, self.max_inclusive) {
            if min > max {
                return true;
            }
        }
        if let (Some(min), Some(max)) = (self.min_exclusive, self.max_exclusive) {
            if min >= max {
                return true;
            }
        }
        if let (Some(min), Some(max)) = (self.min_inclusive, self.max_exclusive) {
            if min >= max {
                return true;
            }
        }
        if let (Some(min), Some(max)) = (self.min_exclusive, self.max_inclusive) {
            if min >= max {
                return true;
            }
        }
        false
    }
}

/// `<xtce:ValidRangeSet>` attached to an integer or float parameter/argument type.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ValidRangeSet {
    /// `validRangeAppliesToCalibrated` attribute (XTCE default is `true`).
    pub applies_to_calibrated: bool,
    /// One or more valid intervals; a value is valid if it falls inside at least one range.
    pub ranges: Vec<NumericRange>,
}

impl ValidRangeSet {
    /// Returns `true` if `value` falls within any declared valid range (or if no ranges exist).
    #[must_use]
    pub fn is_valid(&self, value: f64) -> bool {
        if self.ranges.is_empty() {
            return true;
        }
        self.ranges.iter().any(|range| range.contains(value))
    }
}

/// Severity level produced by evaluating XTCE `<StaticAlarmRanges>`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum AlarmLevel {
    /// Within all declared alarm limits.
    #[default]
    Normal,
    /// Outside `WatchRange`.
    Watch,
    /// Outside `WarningRange`.
    Warning,
    /// Outside `DistressRange`.
    Distress,
    /// Outside `CriticalRange`.
    Critical,
    /// Outside `SevereRange`.
    Severe,
}

impl AlarmLevel {
    /// Uppercase canonical label for display and JSON serialization.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Watch => "WATCH",
            Self::Warning => "WARNING",
            Self::Distress => "DISTRESS",
            Self::Critical => "CRITICAL",
            Self::Severe => "SEVERE",
        }
    }
}

/// `<xtce:DefaultAlarm><xtce:StaticAlarmRanges>` thresholds.
///
/// In OMG XTCE 1.2, each range defines the *nominal* band for that alarm severity: a value
/// falling outside `CriticalRange` triggers [`AlarmLevel::Critical`], outside `WarningRange`
/// triggers [`AlarmLevel::Warning`], and so on from most severe (`Severe`) to mildest (`Watch`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AlarmRanges {
    /// `<WatchRange>`.
    pub watch: Option<NumericRange>,
    /// `<WarningRange>`.
    pub warning: Option<NumericRange>,
    /// `<DistressRange>`.
    pub distress: Option<NumericRange>,
    /// `<CriticalRange>`.
    pub critical: Option<NumericRange>,
    /// `<SevereRange>`.
    pub severe: Option<NumericRange>,
}

impl AlarmRanges {
    /// Returns `true` when no alarm bands are defined.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.watch.is_none()
            && self.warning.is_none()
            && self.distress.is_none()
            && self.critical.is_none()
            && self.severe.is_none()
    }

    /// Evaluates `value` against the declared alarm bands from most severe to mildest.
    #[must_use]
    pub fn evaluate(&self, value: f64) -> AlarmLevel {
        if let Some(range) = self.severe {
            if !range.contains(value) {
                return AlarmLevel::Severe;
            }
        }
        if let Some(range) = self.critical {
            if !range.contains(value) {
                return AlarmLevel::Critical;
            }
        }
        if let Some(range) = self.distress {
            if !range.contains(value) {
                return AlarmLevel::Distress;
            }
        }
        if let Some(range) = self.warning {
            if !range.contains(value) {
                return AlarmLevel::Warning;
            }
        }
        if let Some(range) = self.watch {
            if !range.contains(value) {
                return AlarmLevel::Watch;
            }
        }
        AlarmLevel::Normal
    }

    /// Iterates `(level, range)` pairs for every configured alarm band.
    pub fn iter(&self) -> impl Iterator<Item = (AlarmLevel, NumericRange)> {
        [
            self.watch.map(|r| (AlarmLevel::Watch, r)),
            self.warning.map(|r| (AlarmLevel::Warning, r)),
            self.distress.map(|r| (AlarmLevel::Distress, r)),
            self.critical.map(|r| (AlarmLevel::Critical, r)),
            self.severe.map(|r| (AlarmLevel::Severe, r)),
        ]
        .into_iter()
        .flatten()
    }
}
