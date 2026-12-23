# Decoding 7,200 NASA Satellite Packets in 84 µs: Building a Panic-Free `#![no_std]` XTCE Toolchain in Rust

Every spacecraft speaks in tightly packed bits. A single attitude rate might be a 12-bit two's-complement integer at bit offset 37, followed by a 32-bit MIL-STD-1750A float, followed by a variable-length science payload sized by an earlier header field.

The standard way agencies describe those packets is **OMG XTCE 1.2** (XML Telemetric and Command Exchange). The de facto open-source library for parsing them is [`lasp/space_packet_parser`](https://github.com/lasp/space_packet_parser) in Python. On real mission databases, it has a well-known bottleneck: loading the XML definition and building an object graph often costs more than parsing the downlink itself ([issue #112](https://github.com/lasp/space_packet_parser/issues/112)).

We built [`xtce-rs`](https://github.com/RustSpaceLab/xtce-rs) (part of [RustSpaceLab](https://github.com/RustSpaceLab)) to solve both sides of the problem — loading and decoding on the ground, and encoding/decoding without heap allocation or panic paths on the spacecraft.

## The Numbers

All benchmarks were run with Criterion against the exact same mission files from `lasp/space_packet_parser` (`testdata/golden/reference_timings.json`):

| Workload | `xtce-rs` | `space_packet_parser` | Speedup |
|---|---:|---:|---:|
| Load 1.6 MB CTIM XTCE DB (9,493 parameters) | **10.5 ms** | 120 ms | **11×** |
| Decode 1,499 real CTIM satellite packets | **48 ms** | 5,109 ms | **106×** |
| Decode 7,200 real NASA JPSS-1 geolocation packets (interpreter) | **9.3 ms** | 954 ms | **102×** |
| Decode 7,200 real NASA JPSS-1 geolocation packets (static codegen) | **84 µs** | 954 ms | **11,400×** |

You can try the WebAssembly build directly in your browser (zero server upload) at **[https://altanix.dev/mission-demo/](https://altanix.dev/mission-demo/)** — including a one-click benchmark that decodes those same 7,200 NASA JPSS-1 packets right inside your tab.

## 1. Why a Deliberate Subset Beats Chasing 100% of XTCE

XTCE 1.2 is enormous. Multiple earlier Rust attempts stalled trying to model every corner of the XSD before decoding a single packet. Following the same pragmatic decision as Yamcs, `xtce-rs` classifies every XTCE construct into three levels documented in `SUPPORTED.md`:

- **Decodable**: lowered into a flat arena-backed IR (`XtceDb`) and executed.
- **Represented**: parsed into the IR so `xtce info` still loads real 95%-in-scope mission files and reports the exact remaining gap at decode time.
- **Rejected**: explicitly excluded (e.g., `ServiceSet`, `MessageSet`, `AlgorithmSet`).

This flat arena design eliminates pointer-chasing and per-parameter heap allocations. String and binary fields that land on byte boundaries borrow straight out of the packet `&[u8]`.

## 2. Differential Testing Over 19,025 Packets (Not Just Unit Tests)

Passing unit tests you wrote beside your own code only proves you agreed with yourself. Instead, `cargo xtask diff` compares `xtce-rs` against `space_packet_parser` across **nine streams** — six of them real recorded mission downlinks totaling **19,025 packets**:

1. Every raw and engineering value of the first 64 packets is compared field-by-field.
2. A SHA-256 digest over a canonical encoding of **every packet in the stream** catches any divergence past packet 64.
3. Per-256-packet window digests pinpoint *where* a mismatch occurs instead of only saying *that* it occurred.

Where `xtce-rs` intentionally diverges from the Python reference, the divergence is documented and pinned by tests:
- **`powi` vs `libm pow` on float polynomial calibrators**: at exponent 3, Python's `x ** n` diverges from square-and-multiply `powi` on ~8% of values, and `#![no_std]` generated code cannot call `std`'s `libm pow`.
- **`binary16` NaN payloads**: CPython's `struct` canonicalizes IEEE-754 half-precision NaNs while preserving `f32`/`f64` payloads; `xtce-rs` preserves all three consistently.

## 3. Bidirectional `#![no_std]` Codegen Verified Bit-for-Bit

Interpreted decoding runs 102× faster than Python. For flight software and ultra-low-latency ground ingest, `xtce-codegen` goes two orders of magnitude further: it compiles every concrete container into a Rust `struct` whose offsets, shifts, masks, and restriction criteria are baked in as integer literals.

In `v0.4.0`–`v0.5.0`, codegen became **bidirectional**: every fixed-layout struct emits both `decode(&[u8])` and `encode(&self, buf: &mut [u8]) -> Result<usize, EncodeError>` — strictly `#![no_std]` (`core` only), zero `unsafe`, zero heap allocation, and supporting `<FixedValueEntry>` bit patterns, signed encodings (`twosComplement`, `onesComplement`, `signMagnitude`), IEEE-754 half/single/double, MIL-STD-1750A floats, byte-swapping, fixed-offset `LocationInContainerInBits`, and fixed-count `RepeatEntry`.

Our end-to-end test suite (`xtce-codegen-e2e`) proves **exact bit-for-bit `decode -> encode == original_bytes`** across:
- All **7,200 real NASA JPSS-1** geolocation packets
- All **1,499 real CTIM** satellite packets
- Live **ECSS-E-ST-70-41C (PUS-C)** packets (with CRC-16-CCITT intact)
- MIL-STD-1750A, unaligned little-endian layouts, and `<CommandMetaData>` telecommands

## 4. Proving Absence of Panic Paths in LLVM IR

Denying `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` is table stakes — a single unchecked slice index can still pull `core::panicking` into your flight binary.

In `xtce-flight`, bare-metal probes compile the generated `#![no_std]` code with `--emit=llvm-ir` and grep the emitted IR for any reference to `core::panicking` on **ARM Cortex-M4F (`thumbv7em-none-eabihf`)** and **RISC-V (`riscv32imac-unknown-none-elf`)**. On Cortex-M4F, the probe passes with:

> `no panic path in 11,742 lines of IR for thumbv7em-none-eabihf`

## 5. Closing the Full Spacecraft ↔ Ground Loop

Around the core parser and code generator, the `v0.5.0` release brings together the full operational stack in pure Rust (MIT / Apache-2.0):

- **CCSDS Data Link Stack**: Space Packet (`133.0-B-2`), TM Transfer Frame (`132.0-B-3`), AOS Transfer Frame (`732.0-B-4`), TC Transfer Frame (`232.0-B-4`), CLTU with BCH(63,56) SEC-DED error correction (`231.0-B-4`), and COP-1 CLCW (`232.1-B-2`).
- **ECSS-E-ST-70-41C (PUS-C)**: `#![no_std]` framing, CRC-16-CCITT, SipHash-2-4 telecommand authentication + anti-replay, and a closed-loop HIL OBC responder.
- **Data & Interoperability**: streaming Snappy-compressed Apache Parquet export (`xtce decode --format parquet`), OpenC3 COSMOS & NASA F Prime JSON importers, NASA OpenMCT live plugin compiler, bidirectional ANSI C99 header generator, Wireshark Lua dissector generator, zero-dependency UDP-to-WebSocket bridge (`xtce listen`), XTCE 1.2 LSP + VS Code extension, and GIL-free Python bindings (`xtce-py`).

## Try It Right Now

- **Interactive WASM Demo (zero upload):** [https://altanix.dev/mission-demo/](https://altanix.dev/mission-demo/)
- **Source & Benchmarks:** [https://github.com/RustSpaceLab/xtce-rs](https://github.com/RustSpaceLab/xtce-rs)
- **CLI on crates.io:** `cargo install xtce-cli`
- **Flight & Ground siblings:** [`xtce-flight`](https://github.com/RustSpaceLab/xtce-flight) · [`xtce-gs`](https://github.com/RustSpaceLab/xtce-gs)

If you work on CubeSats, flight software, SDR downlinks, or binary protocol codegen, we'd love your feedback — and we keep curated `good first issue` tickets open on GitHub!
