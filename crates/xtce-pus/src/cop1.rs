//! `#![no_std]` CCSDS 232.1-B-2 Communications Operation Procedure-1 (COP-1)
//! Go-Back-N state machines:
//!
//! * [`Farm1State`] — Frame Acceptance and Reporting Mechanism (on-board receiver)
//!   with sliding positive/negative acceptance windows, lockout handling, BC-frame
//!   `Unlock` and `Set V(R)` commands, and real [`Clcw`] generation.
//! * [`Fop1State`] — Frame Operation Procedure (ground sender) with a fixed-capacity
//!   zero-heap unacknowledged sequence queue, CLCW acknowledgement processing,
//!   Go-Back-N retransmission tracking, and unlock resynchronisation.

use core::fmt;

use crate::ccsds_link::Clcw;

/// Maximum valid CCSDS 6-bit Virtual Channel Identifier (`0..=63`).
const MAX_VCID: u8 = 63;

/// Maximum valid FARM-1 half-window width (`0..=127`), guaranteeing disjoint
/// positive and negative windows across the 8-bit sequence number space.
const MAX_WINDOW: u8 = 127;

/// Errors returned by CCSDS 232.1-B-2 COP-1 state machine operations.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cop1Error {
    /// FARM-1 positive or negative sliding window width exceeds `127`.
    InvalidWindow {
        /// Out-of-range window width supplied.
        value: u8,
    },
    /// FOP-1 sliding window `K` is full and no new Type-AD frame may be sent.
    WindowFull {
        /// Number of currently unacknowledged Type-AD frames.
        unacked: u8,
        /// Configured sliding window limit `K`.
        limit: u8,
    },
    /// FOP-1 static sequence queue capacity `MAX_QUEUE` has been reached.
    QueueFull {
        /// Compile-time capacity of the FOP-1 sequence queue.
        capacity: usize,
    },
    /// Virtual Channel Identifier is outside the 6-bit range `0..=63`.
    InvalidVirtualChannel {
        /// Out-of-range VCID supplied.
        vcid: u8,
    },
    /// Operation cannot proceed while FARM-1 lockout is active.
    LockoutActive,
}

impl fmt::Display for Cop1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWindow { value } => {
                write!(f, "invalid COP-1 window width {value} (expected 0..=127)")
            }
            Self::WindowFull { unacked, limit } => {
                write!(
                    f,
                    "COP-1 sliding window full: {unacked} unacknowledged frame(s), limit {limit}"
                )
            }
            Self::QueueFull { capacity } => {
                write!(f, "COP-1 sequence queue full at capacity {capacity}")
            }
            Self::InvalidVirtualChannel { vcid } => {
                write!(f, "invalid virtual channel id {vcid} (expected 0..=63)")
            }
            Self::LockoutActive => {
                write!(f, "COP-1 FARM-1 lockout is active")
            }
        }
    }
}

impl core::error::Error for Cop1Error {}

/// Outcome of submitting a Type-AD frame sequence number `N(S)` to [`Farm1State`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Farm1Decision {
    /// Frame matched `V(R)` and was accepted; `V(R)` has been incremented mod 256.
    Accepted {
        /// Updated receiver frame sequence number `V(R)`.
        new_vr: u8,
    },
    /// Frame fell ahead of `V(R)` within the positive window; retransmit flag set.
    RetransmitRequested {
        /// Current expected sequence number `V(R)`.
        expected_vr: u8,
        /// Received frame sequence number `N(S)`.
        received_ns: u8,
    },
    /// Frame fell behind `V(R)` within the negative window and was discarded as a duplicate.
    DuplicateDiscarded {
        /// Current expected sequence number `V(R)`.
        expected_vr: u8,
        /// Received frame sequence number `N(S)`.
        received_ns: u8,
    },
    /// Frame fell outside both acceptance windows; FARM-1 entered lockout.
    LockoutEntered {
        /// Current expected sequence number `V(R)`.
        expected_vr: u8,
        /// Received frame sequence number `N(S)`.
        received_ns: u8,
    },
    /// Frame was discarded because FARM-1 is already in lockout.
    LockedOut {
        /// Frozen receiver frame sequence number `V(R)`.
        expected_vr: u8,
    },
}

/// CCSDS 232.1-B-2 FARM-1 (on-board receiver) state machine for a single virtual channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Farm1State {
    vcid: u8,
    v_r: u8,
    positive_window: u8,
    negative_window: u8,
    lockout: bool,
    wait: bool,
    retransmit: bool,
    farm_b_counter: u8,
    no_rf_available: bool,
    no_bit_lock: bool,
}

impl Farm1State {
    /// Creates a new FARM-1 state machine initialised at `V(R) = 0`.
    ///
    /// # Errors
    ///
    /// Returns [`Cop1Error::InvalidVirtualChannel`] if `vcid > 63`, or
    /// [`Cop1Error::InvalidWindow`] if either `positive_window` or `negative_window`
    /// exceeds `127`.
    pub const fn new(
        vcid: u8,
        positive_window: u8,
        negative_window: u8,
    ) -> Result<Self, Cop1Error> {
        if vcid > MAX_VCID {
            return Err(Cop1Error::InvalidVirtualChannel { vcid });
        }
        if positive_window > MAX_WINDOW {
            return Err(Cop1Error::InvalidWindow {
                value: positive_window,
            });
        }
        if negative_window > MAX_WINDOW {
            return Err(Cop1Error::InvalidWindow {
                value: negative_window,
            });
        }
        Ok(Self {
            vcid,
            v_r: 0,
            positive_window,
            negative_window,
            lockout: false,
            wait: false,
            retransmit: false,
            farm_b_counter: 0,
            no_rf_available: false,
            no_bit_lock: false,
        })
    }

    /// Returns the 6-bit Virtual Channel Identifier managed by this FARM-1 instance.
    #[must_use]
    pub const fn vcid(&self) -> u8 {
        self.vcid
    }

    /// Returns the next expected receiver frame sequence number `V(R)`.
    #[must_use]
    pub const fn v_r(&self) -> u8 {
        self.v_r
    }

    /// Returns the configured positive acceptance window width (`PW`).
    #[must_use]
    pub const fn positive_window(&self) -> u8 {
        self.positive_window
    }

    /// Returns the configured negative acceptance window width (`NW`).
    #[must_use]
    pub const fn negative_window(&self) -> u8 {
        self.negative_window
    }

    /// Returns `true` when the FARM-1 Lockout flag is set.
    #[must_use]
    pub const fn lockout(&self) -> bool {
        self.lockout
    }

    /// Returns `true` when the FARM-1 Wait flag is set.
    #[must_use]
    pub const fn wait(&self) -> bool {
        self.wait
    }

    /// Returns `true` when the FARM-1 Retransmit flag is set.
    #[must_use]
    pub const fn retransmit(&self) -> bool {
        self.retransmit
    }

    /// Returns the 2-bit FARM-B counter (`0..=3`).
    #[must_use]
    pub const fn farm_b_counter(&self) -> u8 {
        self.farm_b_counter
    }

    /// Returns the CLCW No RF Available status flag.
    #[must_use]
    pub const fn no_rf_available(&self) -> bool {
        self.no_rf_available
    }

    /// Returns the CLCW No Bit Lock status flag.
    #[must_use]
    pub const fn no_bit_lock(&self) -> bool {
        self.no_bit_lock
    }

    /// Sets the CLCW No RF Available status flag.
    pub const fn set_no_rf_available(&mut self, value: bool) {
        self.no_rf_available = value;
    }

    /// Sets the CLCW No Bit Lock status flag.
    pub const fn set_no_bit_lock(&mut self, value: bool) {
        self.no_bit_lock = value;
    }

    /// Sets the FARM-1 Wait flag.
    pub const fn set_wait(&mut self, value: bool) {
        self.wait = value;
    }

    /// Evaluates an incoming Type-AD frame carrying sequence number `n_s`.
    pub fn accept_ad_frame(&mut self, n_s: u8) -> Farm1Decision {
        if self.lockout {
            return Farm1Decision::LockedOut {
                expected_vr: self.v_r,
            };
        }

        if n_s == self.v_r {
            self.v_r = self.v_r.wrapping_add(1);
            self.retransmit = false;
            return Farm1Decision::Accepted { new_vr: self.v_r };
        }

        let pos_diff = n_s.wrapping_sub(self.v_r);
        let neg_diff = self.v_r.wrapping_sub(n_s);

        if pos_diff < self.positive_window {
            self.retransmit = true;
            Farm1Decision::RetransmitRequested {
                expected_vr: self.v_r,
                received_ns: n_s,
            }
        } else if neg_diff <= self.negative_window {
            Farm1Decision::DuplicateDiscarded {
                expected_vr: self.v_r,
                received_ns: n_s,
            }
        } else {
            self.lockout = true;
            Farm1Decision::LockoutEntered {
                expected_vr: self.v_r,
                received_ns: n_s,
            }
        }
    }

    /// Applies a Type-BC `Unlock` control command.
    ///
    /// Clears `lockout`, `retransmit`, and `wait`, and increments the 2-bit
    /// `farm_b_counter` modulo 4.
    pub fn accept_bc_unlock(&mut self) {
        self.lockout = false;
        self.retransmit = false;
        self.wait = false;
        self.farm_b_counter = self.farm_b_counter.wrapping_add(1) & 0x03;
    }

    /// Applies a Type-BC `Set V(R)` control command.
    ///
    /// Per CCSDS 232.1-B-2, this directive is ignored when FARM-1 lockout is active.
    /// Otherwise it sets `V(R)` to `new_vr`, clears `retransmit` and `wait`, and
    /// increments the 2-bit `farm_b_counter` modulo 4.
    pub fn accept_bc_set_vr(&mut self, new_vr: u8) {
        if !self.lockout {
            self.v_r = new_vr;
            self.retransmit = false;
            self.wait = false;
            self.farm_b_counter = self.farm_b_counter.wrapping_add(1) & 0x03;
        }
    }

    /// Builds a CCSDS 232.1-B-2 [`Clcw`] snapshot reflecting this FARM-1 state.
    #[must_use]
    pub const fn build_clcw(&self) -> Clcw {
        Clcw {
            control_word_type: 0,
            clcw_version: 0,
            status_field: 0,
            cop_in_effect: 1,
            virtual_channel_id: self.vcid,
            rsvd_spare: 0,
            no_rf_available: self.no_rf_available,
            no_bit_lock: self.no_bit_lock,
            lockout: self.lockout,
            wait: self.wait,
            retransmit: self.retransmit,
            farm_b_counter: self.farm_b_counter & 0x03,
            report_value: self.v_r,
        }
    }
}

/// Action recommended by [`Fop1State::process_clcw`] after inspecting a received [`Clcw`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fop1Action {
    /// No new acknowledgements and no retransmission required.
    Idle,
    /// One or more queued frames were acknowledged without requiring retransmission.
    Acknowledged {
        /// Number of frames removed from the unacknowledged queue.
        count: u8,
        /// Updated oldest unacknowledged sequence number `NN(R)`.
        nn_r: u8,
    },
    /// Receiver requested Go-Back-N retransmission starting from `start_seq`.
    RetransmitFrom {
        /// First unacknowledged frame sequence number to retransmit.
        start_seq: u8,
        /// Number of queued frames to retransmit.
        count: u8,
        /// 1-based retransmission attempt counter since the last acknowledgement.
        attempt: u8,
    },
    /// Remote FARM-1 reported lockout; ground operator must initiate `Unlock`.
    LockoutDetected {
        /// Receiver `V(R)` reported in the CLCW.
        report_value: u8,
    },
    /// Retransmission attempts exceeded the configured limit.
    RetransmitLimitExceeded {
        /// First unacknowledged frame sequence number.
        start_seq: u8,
        /// Attempt count that exceeded the limit.
        attempts: u8,
    },
}

/// CCSDS 232.1-B-2 FOP-1 (ground sender) state machine with static queue capacity `MAX_QUEUE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fop1State<const MAX_QUEUE: usize> {
    v_s: u8,
    nn_r: u8,
    sliding_window_k: u8,
    retransmit_limit: u8,
    tx_count: u8,
    sent_seqs: [u8; MAX_QUEUE],
    queued_len: usize,
}

impl<const MAX_QUEUE: usize> Fop1State<MAX_QUEUE> {
    /// Creates a new FOP-1 state machine initialised at `V(S) = NN(R) = 0`.
    #[must_use]
    pub const fn new(sliding_window_k: u8, retransmit_limit: u8) -> Self {
        Self {
            v_s: 0,
            nn_r: 0,
            sliding_window_k,
            retransmit_limit,
            tx_count: 0,
            sent_seqs: [0u8; MAX_QUEUE],
            queued_len: 0,
        }
    }

    /// Returns the next transmitter frame sequence number `V(S)`.
    #[must_use]
    pub const fn v_s(&self) -> u8 {
        self.v_s
    }

    /// Returns the oldest unacknowledged frame sequence number `NN(R)`.
    #[must_use]
    pub const fn nn_r(&self) -> u8 {
        self.nn_r
    }

    /// Returns the number of currently unacknowledged frames in the queue.
    #[must_use]
    pub const fn queued_len(&self) -> usize {
        self.queued_len
    }

    /// Returns the current retransmission attempt count since the last acknowledgement.
    #[must_use]
    pub const fn tx_count(&self) -> u8 {
        self.tx_count
    }

    /// Returns the configured sliding window width `K`.
    #[must_use]
    pub const fn sliding_window_k(&self) -> u8 {
        self.sliding_window_k
    }

    /// Returns the configured maximum number of retransmission attempts.
    #[must_use]
    pub const fn retransmit_limit(&self) -> u8 {
        self.retransmit_limit
    }

    /// Allocates and queues the next Type-AD sequence number `N(S) = V(S)`.
    ///
    /// # Errors
    ///
    /// Returns [`Cop1Error::WindowFull`] if the number of unacknowledged frames has
    /// reached `sliding_window_k`, or [`Cop1Error::QueueFull`] if `MAX_QUEUE` is exhausted.
    pub fn send_ad_frame(&mut self) -> Result<u8, Cop1Error> {
        if self.queued_len >= usize::from(self.sliding_window_k) {
            return Err(Cop1Error::WindowFull {
                unacked: self.queued_len as u8,
                limit: self.sliding_window_k,
            });
        }
        let Some(slot) = self.sent_seqs.get_mut(self.queued_len) else {
            return Err(Cop1Error::QueueFull {
                capacity: MAX_QUEUE,
            });
        };
        let assigned_ns = self.v_s;
        *slot = assigned_ns;
        self.queued_len = self.queued_len.saturating_add(1);
        self.v_s = self.v_s.wrapping_add(1);
        Ok(assigned_ns)
    }

    /// Processes an incoming [`Clcw`] and returns the next FOP-1 protocol action.
    ///
    /// A report value outside the outstanding sequence interval `[NN(R), V(S)]`
    /// is treated as acknowledging zero frames to avoid draining unacknowledged entries.
    pub fn process_clcw(&mut self, clcw: &Clcw) -> Fop1Action {
        if clcw.lockout {
            return Fop1Action::LockoutDetected {
                report_value: clcw.report_value,
            };
        }

        let raw_acked = clcw.report_value.wrapping_sub(self.nn_r);
        let raw_acked_len = usize::from(raw_acked);
        let acked = if raw_acked_len <= self.queued_len {
            raw_acked
        } else {
            0
        };
        let acked_len = usize::from(acked);

        if acked_len > 0 {
            let new_len = self.queued_len.saturating_sub(acked_len);
            let mut dst_idx = 0usize;
            while dst_idx < new_len {
                let Some(src_val) = self
                    .sent_seqs
                    .get(dst_idx.saturating_add(acked_len))
                    .copied()
                else {
                    break;
                };
                let Some(dst_slot) = self.sent_seqs.get_mut(dst_idx) else {
                    break;
                };
                *dst_slot = src_val;
                dst_idx = dst_idx.saturating_add(1);
            }
            self.queued_len = new_len;
            self.nn_r = self.nn_r.wrapping_add(acked);
            self.tx_count = 0;
        }

        if clcw.retransmit && self.queued_len > 0 {
            let Some(next_tx) = self.tx_count.checked_add(1) else {
                return Fop1Action::RetransmitLimitExceeded {
                    start_seq: self.nn_r,
                    attempts: self.tx_count,
                };
            };
            self.tx_count = next_tx;
            if self.tx_count > self.retransmit_limit {
                return Fop1Action::RetransmitLimitExceeded {
                    start_seq: self.nn_r,
                    attempts: self.tx_count,
                };
            }
            return Fop1Action::RetransmitFrom {
                start_seq: self.nn_r,
                count: self.queued_len as u8,
                attempt: self.tx_count,
            };
        }

        if acked > 0 {
            Fop1Action::Acknowledged {
                count: acked,
                nn_r: self.nn_r,
            }
        } else {
            Fop1Action::Idle
        }
    }

    /// Resynchronises FOP-1 state after a confirmed Type-BC `Unlock` directive.
    pub const fn apply_unlock_complete(&mut self, report_value: u8) {
        self.v_s = report_value;
        self.nn_r = report_value;
        self.queued_len = 0;
        self.tx_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn farm1_constructor_validation() {
        assert_eq!(
            Farm1State::new(64, 5, 5),
            Err(Cop1Error::InvalidVirtualChannel { vcid: 64 })
        );
        assert_eq!(
            Farm1State::new(0, 128, 5),
            Err(Cop1Error::InvalidWindow { value: 128 })
        );
        assert_eq!(
            Farm1State::new(0, 5, 128),
            Err(Cop1Error::InvalidWindow { value: 128 })
        );

        let mut farm = Farm1State::new(7, 127, 127).expect("valid max parameters");
        assert_eq!(farm.vcid(), 7);
        assert_eq!(farm.v_r(), 0);
        assert_eq!(farm.positive_window(), 127);
        assert_eq!(farm.negative_window(), 127);
        assert!(!farm.lockout());
        assert!(!farm.wait());
        assert!(!farm.retransmit());
        assert_eq!(farm.farm_b_counter(), 0);
        assert!(!farm.no_rf_available());
        assert!(!farm.no_bit_lock());

        farm.set_no_rf_available(true);
        farm.set_no_bit_lock(true);
        farm.set_wait(true);
        assert!(farm.no_rf_available());
        assert!(farm.no_bit_lock());
        assert!(farm.wait());
    }

    #[test]
    fn nominal_ad_stream_and_clcw_acks() {
        let mut fop: Fop1State<8> = Fop1State::new(8, 3);
        let mut farm = Farm1State::new(1, 5, 5).expect("valid farm");

        for expected_ns in 0..5u8 {
            let ns = fop.send_ad_frame().expect("queues AD frame");
            assert_eq!(ns, expected_ns);
            assert_eq!(
                farm.accept_ad_frame(ns),
                Farm1Decision::Accepted {
                    new_vr: expected_ns + 1
                }
            );
        }

        assert_eq!(fop.v_s(), 5);
        assert_eq!(farm.v_r(), 5);
        assert_eq!(fop.queued_len(), 5);

        let clcw = farm.build_clcw();
        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::Acknowledged { count: 5, nn_r: 5 }
        );
        assert_eq!(fop.queued_len(), 0);
        assert_eq!(fop.nn_r(), 5);
        assert_eq!(fop.tx_count(), 0);
        assert_eq!(fop.process_clcw(&clcw), Fop1Action::Idle);
    }

    #[test]
    fn dropped_frame_triggers_go_back_n_retransmission_and_recovery() {
        let mut fop: Fop1State<8> = Fop1State::new(6, 3);
        let mut farm = Farm1State::new(2, 5, 5).expect("valid farm");

        // Send 0, 1, 2, 3, 4; drop frame 2 on the uplink.
        let mut seqs = [0u8; 5];
        for slot in &mut seqs {
            *slot = fop.send_ad_frame().expect("queues frame");
        }
        assert_eq!(seqs, [0, 1, 2, 3, 4]);

        assert_eq!(
            farm.accept_ad_frame(0),
            Farm1Decision::Accepted { new_vr: 1 }
        );
        assert_eq!(
            farm.accept_ad_frame(1),
            Farm1Decision::Accepted { new_vr: 2 }
        );
        // Frame 2 lost; frames 3 and 4 arrive out of order.
        assert_eq!(
            farm.accept_ad_frame(3),
            Farm1Decision::RetransmitRequested {
                expected_vr: 2,
                received_ns: 3
            }
        );
        assert_eq!(
            farm.accept_ad_frame(4),
            Farm1Decision::RetransmitRequested {
                expected_vr: 2,
                received_ns: 4
            }
        );
        assert!(farm.retransmit());

        let clcw = farm.build_clcw();
        assert_eq!(clcw.report_value, 2);
        assert!(clcw.retransmit);
        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::RetransmitFrom {
                start_seq: 2,
                count: 3,
                attempt: 1
            }
        );
        assert_eq!(fop.nn_r(), 2);
        assert_eq!(fop.queued_len(), 3);
        assert_eq!(fop.tx_count(), 1);

        // Retransmit 2, 3, 4 in order.
        assert_eq!(
            farm.accept_ad_frame(2),
            Farm1Decision::Accepted { new_vr: 3 }
        );
        assert!(!farm.retransmit());
        assert_eq!(
            farm.accept_ad_frame(3),
            Farm1Decision::Accepted { new_vr: 4 }
        );
        assert_eq!(
            farm.accept_ad_frame(4),
            Farm1Decision::Accepted { new_vr: 5 }
        );

        let recovery_clcw = farm.build_clcw();
        assert!(!recovery_clcw.retransmit);
        assert_eq!(
            fop.process_clcw(&recovery_clcw),
            Fop1Action::Acknowledged { count: 3, nn_r: 5 }
        );
        assert_eq!(fop.queued_len(), 0);
        assert_eq!(fop.tx_count(), 0);
    }

    #[test]
    fn retransmit_limit_exceeded() {
        let mut fop: Fop1State<4> = Fop1State::new(4, 2);
        let mut farm = Farm1State::new(0, 4, 4).expect("valid farm");

        assert_eq!(fop.send_ad_frame(), Ok(0));
        assert_eq!(fop.send_ad_frame(), Ok(1));
        assert_eq!(
            farm.accept_ad_frame(1),
            Farm1Decision::RetransmitRequested {
                expected_vr: 0,
                received_ns: 1
            }
        );
        let clcw = farm.build_clcw();

        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::RetransmitFrom {
                start_seq: 0,
                count: 2,
                attempt: 1
            }
        );
        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::RetransmitFrom {
                start_seq: 0,
                count: 2,
                attempt: 2
            }
        );
        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::RetransmitLimitExceeded {
                start_seq: 0,
                attempts: 3
            }
        );
    }

    #[test]
    fn duplicate_frame_discarded_in_negative_window() {
        let mut farm = Farm1State::new(3, 5, 3).expect("valid farm");
        for ns in 0..5u8 {
            assert_eq!(
                farm.accept_ad_frame(ns),
                Farm1Decision::Accepted { new_vr: ns + 1 }
            );
        }
        // V(R) = 5, negative window = 3 -> duplicates are 4, 3, 2.
        for dup in [4u8, 3, 2] {
            assert_eq!(
                farm.accept_ad_frame(dup),
                Farm1Decision::DuplicateDiscarded {
                    expected_vr: 5,
                    received_ns: dup
                }
            );
            assert!(!farm.lockout());
            assert!(!farm.retransmit());
        }
        assert_eq!(farm.v_r(), 5);
    }

    #[test]
    fn lockout_detection_and_unlock_recovery() {
        let mut fop: Fop1State<8> = Fop1State::new(4, 3);
        let mut farm = Farm1State::new(4, 4, 4).expect("valid farm");

        assert_eq!(fop.send_ad_frame(), Ok(0));
        assert_eq!(fop.send_ad_frame(), Ok(1));
        assert_eq!(
            farm.accept_ad_frame(0),
            Farm1Decision::Accepted { new_vr: 1 }
        );

        // Jump far outside both windows (V(R) = 1, N(S) = 100).
        assert_eq!(
            farm.accept_ad_frame(100),
            Farm1Decision::LockoutEntered {
                expected_vr: 1,
                received_ns: 100
            }
        );
        assert!(farm.lockout());

        // Subsequent AD frames stay locked out, even the expected sequence number.
        assert_eq!(
            farm.accept_ad_frame(1),
            Farm1Decision::LockedOut { expected_vr: 1 }
        );

        let lockout_clcw = farm.build_clcw();
        assert!(lockout_clcw.lockout);
        assert_eq!(
            fop.process_clcw(&lockout_clcw),
            Fop1Action::LockoutDetected { report_value: 1 }
        );

        // Recovery via BC Unlock + FOP resynchronisation.
        farm.set_wait(true);
        farm.accept_bc_unlock();
        assert!(!farm.lockout());
        assert!(!farm.retransmit());
        assert!(!farm.wait());
        assert_eq!(farm.farm_b_counter(), 1);

        let unlocked_clcw = farm.build_clcw();
        assert!(!unlocked_clcw.lockout);
        fop.apply_unlock_complete(unlocked_clcw.report_value);
        assert_eq!(fop.v_s(), 1);
        assert_eq!(fop.nn_r(), 1);
        assert_eq!(fop.queued_len(), 0);
        assert_eq!(fop.tx_count(), 0);

        // Normal transmission resumes at sequence number 1.
        assert_eq!(fop.send_ad_frame(), Ok(1));
        assert_eq!(
            farm.accept_ad_frame(1),
            Farm1Decision::Accepted { new_vr: 2 }
        );
    }

    #[test]
    fn bc_set_vr_effective_when_unlocked_and_ignored_when_locked_out() {
        let mut farm = Farm1State::new(5, 4, 4).expect("valid farm");
        farm.set_wait(true);
        let _ = farm.accept_ad_frame(2); // sets retransmit = true
        assert!(farm.retransmit());

        farm.accept_bc_set_vr(42);
        assert_eq!(farm.v_r(), 42);
        assert!(!farm.retransmit());
        assert!(!farm.wait());
        assert_eq!(farm.farm_b_counter(), 1);

        // Enter lockout and verify Set V(R) is ignored.
        assert_eq!(
            farm.accept_ad_frame(100),
            Farm1Decision::LockoutEntered {
                expected_vr: 42,
                received_ns: 100
            }
        );
        farm.accept_bc_set_vr(7);
        assert!(farm.lockout());
        assert_eq!(farm.v_r(), 42);
        assert_eq!(farm.farm_b_counter(), 1);

        // Verify FARM-B counter wraps modulo 4.
        farm.accept_bc_unlock(); // 2
        farm.accept_bc_set_vr(10); // 3
        farm.accept_bc_set_vr(11); // 0
        assert_eq!(farm.farm_b_counter(), 0);
    }

    #[test]
    fn mod_256_wraparound_across_boundary() {
        let mut fop: Fop1State<8> = Fop1State::new(8, 3);
        let mut farm = Farm1State::new(6, 5, 5).expect("valid farm");

        farm.accept_bc_set_vr(253);
        fop.apply_unlock_complete(253);

        let expected = [253u8, 254, 255, 0, 1, 2];
        for ns in expected {
            assert_eq!(fop.send_ad_frame(), Ok(ns));
            assert_eq!(
                farm.accept_ad_frame(ns),
                Farm1Decision::Accepted {
                    new_vr: ns.wrapping_add(1)
                }
            );
        }

        // Duplicate across wraparound (V(R) = 3, N(S) = 255 -> neg_diff = 4 <= 5).
        assert_eq!(
            farm.accept_ad_frame(255),
            Farm1Decision::DuplicateDiscarded {
                expected_vr: 3,
                received_ns: 255
            }
        );

        let clcw = farm.build_clcw();
        assert_eq!(clcw.report_value, 3);
        assert_eq!(
            fop.process_clcw(&clcw),
            Fop1Action::Acknowledged { count: 6, nn_r: 3 }
        );
        assert_eq!(fop.queued_len(), 0);
        assert_eq!(fop.nn_r(), 3);
        assert_eq!(fop.v_s(), 3);
    }

    #[test]
    fn real_clcw_wire_encode_parse_round_trip() {
        let mut farm = Farm1State::new(19, 5, 5).expect("valid farm");
        farm.set_no_rf_available(true);
        farm.set_no_bit_lock(false);
        farm.set_wait(true);
        assert_eq!(
            farm.accept_ad_frame(2),
            Farm1Decision::RetransmitRequested {
                expected_vr: 0,
                received_ns: 2
            }
        );
        farm.accept_bc_unlock();
        farm.accept_bc_set_vr(0xAB);
        farm.set_wait(true);

        let clcw = farm.build_clcw();
        assert_eq!(clcw.control_word_type, 0);
        assert_eq!(clcw.clcw_version, 0);
        assert_eq!(clcw.cop_in_effect, 1);
        assert_eq!(clcw.virtual_channel_id, 19);
        assert_eq!(clcw.farm_b_counter, 2);
        assert_eq!(clcw.report_value, 0xAB);

        let wire = clcw.encode().expect("encodes real CLCW");
        let parsed = Clcw::parse(wire).expect("parses real CLCW");
        assert_eq!(parsed, clcw);

        let mut fop: Fop1State<4> = Fop1State::new(4, 2);
        fop.apply_unlock_complete(0xA9);
        assert_eq!(fop.send_ad_frame(), Ok(0xA9));
        assert_eq!(fop.send_ad_frame(), Ok(0xAA));
        assert_eq!(
            fop.process_clcw(&parsed),
            Fop1Action::Acknowledged {
                count: 2,
                nn_r: 0xAB
            }
        );
        assert_eq!(fop.queued_len(), 0);
    }

    #[test]
    fn window_full_queue_full_and_stale_clcw_handling() {
        // Window limit smaller than static queue capacity.
        let mut win_fop: Fop1State<4> = Fop1State::new(2, 1);
        assert_eq!(win_fop.sliding_window_k(), 2);
        assert_eq!(win_fop.retransmit_limit(), 1);
        assert_eq!(win_fop.send_ad_frame(), Ok(0));
        assert_eq!(win_fop.send_ad_frame(), Ok(1));
        assert_eq!(
            win_fop.send_ad_frame(),
            Err(Cop1Error::WindowFull {
                unacked: 2,
                limit: 2
            })
        );

        // Stale CLCW behind NN(R) must not drain unacknowledged frames.
        let stale = Clcw {
            control_word_type: 0,
            clcw_version: 0,
            status_field: 0,
            cop_in_effect: 1,
            virtual_channel_id: 0,
            rsvd_spare: 0,
            no_rf_available: false,
            no_bit_lock: false,
            lockout: false,
            wait: false,
            retransmit: false,
            farm_b_counter: 0,
            report_value: 250,
        };
        assert_eq!(win_fop.process_clcw(&stale), Fop1Action::Idle);
        assert_eq!(win_fop.queued_len(), 2);
        assert_eq!(win_fop.nn_r(), 0);

        // Static queue capacity smaller than sliding window limit.
        let mut q_fop: Fop1State<2> = Fop1State::new(5, 1);
        assert_eq!(q_fop.send_ad_frame(), Ok(0));
        assert_eq!(q_fop.send_ad_frame(), Ok(1));
        assert_eq!(
            q_fop.send_ad_frame(),
            Err(Cop1Error::QueueFull { capacity: 2 })
        );
    }

    #[test]
    fn error_display_messages_are_non_empty() {
        use core::fmt::Write;
        let errors = [
            Cop1Error::InvalidWindow { value: 200 },
            Cop1Error::WindowFull {
                unacked: 4,
                limit: 4,
            },
            Cop1Error::QueueFull { capacity: 8 },
            Cop1Error::InvalidVirtualChannel { vcid: 64 },
            Cop1Error::LockoutActive,
        ];
        for err in errors {
            let mut buf = [0u8; 128];
            let mut cursor = SliceWriter {
                buf: &mut buf,
                pos: 0,
            };
            write!(cursor, "{err}").expect("formats Cop1Error");
            assert!(cursor.pos > 0);
        }
    }

    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }

    impl core::fmt::Write for SliceWriter<'_> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let bytes = s.as_bytes();
            let end = self.pos.checked_add(bytes.len()).ok_or(fmt::Error)?;
            let dst = self.buf.get_mut(self.pos..end).ok_or(fmt::Error)?;
            dst.copy_from_slice(bytes);
            self.pos = end;
            Ok(())
        }
    }
}
