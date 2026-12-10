//! The frames of a realtime session, whichever transport carries them.
//!
//! A WebSocket backend, whether a WASM component or a subprocess, exchanges
//! the same three kinds of frame with the consumer. These types hold no
//! transport detail, so they are available without the `wasm` feature.

use tokio::sync::mpsc;

/// One WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    /// A text frame.
    Text(String),
    /// A binary frame.
    Binary(Vec<u8>),
    /// The peer closed the connection.
    Close(CloseFrame),
}

/// The code and reason of a WebSocket close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    /// The close status code.
    pub code: u16,
    /// The reason text, possibly empty.
    pub reason: String,
}

/// Capacity of the consumer→guest `incoming` channel. Bounds per-session memory:
/// a client streaming audio faster than the guest drains it applies TCP
/// backpressure rather than growing an unbounded buffer (audit 2 Tier 1 #7).
pub const CONSUMER_INCOMING_CAPACITY: usize = 256;

/// The host-side bridge between the consumer-facing axum WebSocket and the
/// guest's realtime session. The axum endpoint task owns the opposite ends of
/// these channels: it forwards frames it reads off the consumer socket into
/// `incoming`, and writes frames the guest emits on `outgoing` back to the
/// consumer.
pub struct ConsumerStreamTransport {
    /// Frames arriving FROM the consumer (axum) TO the guest. Bounded
    /// ([`CONSUMER_INCOMING_CAPACITY`]) so a fast producer can't exhaust memory.
    pub incoming: mpsc::Receiver<WsFrame>,
    /// Frames the guest sends OUT to the consumer (axum forwards them).
    pub outgoing: mpsc::UnboundedSender<WsFrame>,
}
