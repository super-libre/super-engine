// SPDX-License-Identifier: GPL-3.0-only
//! A realtime session over the backend's own socket: the frames those WASM
//! backends exchange through `ws-server`, carried to a subprocess backend as
//! a WebSocket upgrade of one of its `/v1` routes.

use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Error, Result};
use futures_util::{Sink, Stream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame as WireClose;

use super::Connection;
use crate::realtime::{CloseFrame, WsFrame};

/// The socket the upgraded connection runs over.
type Wire = hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>;

/// One open WebSocket session with a backend. A stream of the frames the
/// backend sends, a sink for the frames sent to it.
pub struct BackendSocket {
    ws: WebSocketStream<Wire>,
    /// Whether the close frame has been yielded; the stream ends after it.
    closed: bool,
    /// Keeps the task that drove the HTTP connection until the upgrade, which
    /// ends it by handing over the socket, and aborts it when the session drops.
    _connection: Connection,
}

impl BackendSocket {
    pub(super) fn new(ws: WebSocketStream<Wire>, connection: Connection) -> Self {
        Self {
            ws,
            closed: false,
            _connection: connection,
        }
    }
}

impl Stream for BackendSocket {
    type Item = Result<WsFrame>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if self.closed {
                return Poll::Ready(None);
            }
            let message = match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
                Poll::Ready(Some(Ok(message))) => message,
            };
            let frame = match message {
                Message::Text(text) => WsFrame::Text(text.as_str().to_owned()),
                Message::Binary(bytes) => WsFrame::Binary(bytes.to_vec()),
                Message::Close(close) => {
                    self.closed = true;
                    WsFrame::Close(close.map_or_else(
                        || CloseFrame {
                            code: 1005,
                            reason: String::new(),
                        },
                        |c| CloseFrame {
                            code: c.code.into(),
                            reason: c.reason.as_str().to_owned(),
                        },
                    ))
                }
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
            };
            return Poll::Ready(Some(Ok(frame)));
        }
    }
}

impl Sink<WsFrame> for BackendSocket {
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.ws).poll_ready(cx).map_err(Into::into)
    }

    fn start_send(mut self: Pin<&mut Self>, frame: WsFrame) -> Result<()> {
        let message = match frame {
            WsFrame::Text(text) => Message::text(text),
            WsFrame::Binary(bytes) => Message::binary(bytes),
            // 1005 stands for "no code" and must never be sent.
            WsFrame::Close(CloseFrame { code: 1005, .. }) => Message::Close(None),
            WsFrame::Close(close) => Message::Close(Some(WireClose {
                code: close.code.into(),
                reason: close.reason.into(),
            })),
        };
        Pin::new(&mut self.ws)
            .start_send(message)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.ws).poll_flush(cx).map_err(Into::into)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.ws).poll_close(cx).map_err(Into::into)
    }
}
