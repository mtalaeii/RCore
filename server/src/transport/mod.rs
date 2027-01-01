//! Server-side transports, XTLS REALITY TLS 1.3 server, TLS acceptor,
//! WS / HTTPUpgrade / gRPC acceptors, and single-port L4/L7 multiplexer.

pub mod mux;
pub mod reality;
pub mod stream;
pub mod tls;
