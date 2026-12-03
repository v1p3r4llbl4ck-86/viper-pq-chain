// SPDX-License-Identifier: BUSL-1.1
//! Loopback ports for the nodes a test starts.
//!
//! Binding port 0, reading the number and letting it go gives a port of the
//! ephemeral range: the one the system takes source ports from. Between that
//! moment and the start of the node, an outgoing connection of another node
//! of the same test could take it, and the node failed with "address in
//! use". These come from below that range (32768 on Linux), each once per
//! process, and only if both TCP (HTTP, libp2p) and UDP (QUIC) are free.

use std::{
    net::{TcpListener, UdpSocket},
    sync::atomic::{AtomicU32, Ordering},
};

const FIRST: u32 = 20_000;
const COUNT: u32 = 12_000;

/// `127.0.0.1:<port>`, a port no other call of this process has returned.
pub fn reserve_local_addr() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Two test binaries at the same time start from different places.
    let offset = std::process::id().wrapping_mul(97) % COUNT;
    for _ in 0..COUNT {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + (offset + n) % COUNT;
        let addr = format!("127.0.0.1:{port}");
        if TcpListener::bind(&addr).is_ok() && UdpSocket::bind(&addr).is_ok() {
            return addr;
        }
    }
    panic!(
        "no free loopback port between {FIRST} and {}",
        FIRST + COUNT
    );
}
