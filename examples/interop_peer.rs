//! The Rust side of `interop/session-interop.sh`: connects to the Go peer
//! (`interop/go/peer`), runs a noisesh handshake and an in-band mux session
//! with it, and prints the handshake hash.
//!
//! Usage: `interop_peer <address> <initiator|responder> <protocol string>
//! <unprotected key file>`

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use noisesh::agent;
use noisesh::keyfile;
use noisesh::mux::inband::{Channel, Mux};
use noisesh::noise::{self, Handshake};
use noisesh::protocol::Instance;

/// More than one channel window, so credit has to flow.
const PAYLOAD_SIZE: usize = 3 << 20;
const WAIT: Duration = Duration::from_secs(60);
const OPEN_PARAMS: [u8; 3] = [0xa1, 0x00, 0x01];
const EXEC_PARAMS: [u8; 5] = [0xa1, 0x00, 0x62, 0x6c, 0x73];
const REPLY_PARAMS: [u8; 3] = [0xa1, 0x00, 0x00];

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let [_, address, role, protocol_string, key_path] = args.as_slice() else {
        return Err("usage: interop_peer <address> <role> <protocol> <key file>".into());
    };
    let protocol = Instance::parse("interop", protocol_string)?.validate()?;
    let key = keyfile::load(Path::new(key_path))?.decrypt(b"")?;
    let static_key = agent::soft_key(&key)?;

    let mut stream = TcpStream::connect(address)?;
    let handshake = if role == "initiator" {
        Handshake::initiator(&protocol, static_key, None, &[])?
    } else {
        Handshake::responder(&protocol, static_key, &[])?
    };
    let (session, _) = noise::run(handshake, &mut stream, &[])?;
    println!("handshake {}", hex(&session.handshake_hash));

    let mux = Mux::new(Box::new(stream), session)?;
    if role == "initiator" {
        open_and_check(&mux)?;
    } else {
        accept_and_echo(&mux)?;
    }
    println!("session ok");
    Ok(())
}

fn payload() -> Vec<u8> {
    (0..PAYLOAD_SIZE).map(|i| (i * 7) as u8).collect()
}

/// Opens a channel, sends the payload while reading the echo, makes a
/// request and pings.
fn open_and_check(mux: &Mux) -> Result<(), Box<dyn Error>> {
    let channel = mux.open("session", OPEN_PARAMS.to_vec(), WAIT)?;
    let want = payload();
    let echoed = thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut echoed = Vec::new();
            (&channel).read_to_end(&mut echoed).map(|_| echoed)
        });
        (&channel).write_all(&want)?;
        channel.close_write()?;
        reader
            .join()
            .map_err(|_| "reader panicked")?
            .map_err(Box::<dyn Error>::from)
    })?;
    if echoed != want {
        return Err(format!("echo: got {} bytes, want {}", echoed.len(), want.len()).into());
    }
    let (ok, reply) = channel.request("exec", EXEC_PARAMS.to_vec(), WAIT)?;
    if !ok || reply != REPLY_PARAMS {
        return Err(format!("reply {ok} {}", hex(&reply)).into());
    }
    mux.ping(WAIT)?;
    channel.close()?;
    Ok(())
}

/// Accepts a channel, echoes its data and answers its request.
fn accept_and_echo(mux: &Mux) -> Result<(), Box<dyn Error>> {
    let incoming = mux.accept(WAIT)?;
    if incoming.channel_type() != "session" || incoming.params() != OPEN_PARAMS {
        return Err(format!(
            "open {:?} {}",
            incoming.channel_type(),
            hex(incoming.params())
        )
        .into());
    }
    let channel: Channel = incoming.accept()?;
    std::io::copy(&mut &channel, &mut &channel)?;
    channel.close_write()?;
    let request = channel.next_request().ok_or("no request")?;
    if request.kind() != "exec" || request.params() != EXEC_PARAMS {
        return Err(format!("request {request:?}").into());
    }
    request.reply(true, REPLY_PARAMS.to_vec())?;
    mux.ping(WAIT)?;
    // The initiator closes the channel when it is done; wait for that.
    while channel.next_request().is_some() {}
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
