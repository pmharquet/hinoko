//! HTTP around the API: the server and its headers, the files of the web UI, the requests to
//! addresses users enter, the API's error answer and the TLS settings of the hub's clients.

pub mod error;
pub mod headers;
pub mod outbound;
pub mod serve;
pub mod tls;
pub mod web;
