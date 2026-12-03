use std::fs::File;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use guest_contract::instance_env::InstanceConfig;
use guest_contract::vsock::GUEST_CONTROL_HTTP_PORT;
use nix::unistd::{ForkResult, Pid};

use crate::guest::{log, vsock};

const MAX_CONNECTIONS: usize = 16;

pub(super) fn start(config: &InstanceConfig) -> Option<Pid> {
    let port = config.hook_port()?;
    #[allow(unsafe_code)]
    match unsafe { nix::unistd::fork() } {
        Ok(ForkResult::Parent { child }) => Some(child),
        Ok(ForkResult::Child) => {
            let _ = nix::sys::signal::SigSet::all().thread_unblock();
            serve_vsock(port)
        }
        Err(error) => {
            log(&format!(
                "the guest control HTTP bridge could not be started: {error}"
            ));
            None
        }
    }
}

fn serve_vsock(port: u16) -> ! {
    let Ok(listener) = vsock::listener(GUEST_CONTROL_HTTP_PORT) else {
        log("the guest control HTTP vsock port could not be opened");
        std::process::exit(1);
    };
    serve(
        || vsock::accept_from_host(&listener).map_err(io::Error::from),
        move || TcpStream::connect(("127.0.0.1", port)),
    )
}

fn serve<A, D>(mut accept: A, dial: D) -> !
where
    A: FnMut() -> io::Result<OwnedFd>,
    D: Fn() -> io::Result<TcpStream> + Send + Sync + 'static,
{
    let active = Arc::new(AtomicUsize::new(0));
    let dial = Arc::new(dial);
    loop {
        let Ok(host) = accept() else {
            continue;
        };
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let active = active.clone();
        let dial = dial.clone();
        std::thread::spawn(move || {
            if let Ok(guest) = dial() {
                let _ = relay(host, guest);
            }
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

fn relay(host: OwnedFd, guest: TcpStream) -> io::Result<()> {
    let mut from_host = File::from(host);
    let mut to_host = from_host.try_clone()?;
    let mut from_guest = guest.try_clone()?;
    let mut to_guest = guest;
    let downstream = std::thread::spawn(move || {
        let _ = io::copy(&mut from_host, &mut to_guest);
        let _ = to_guest.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut from_guest, &mut to_host);
    let _ = nix::sys::socket::shutdown(to_host.as_raw_fd(), nix::sys::socket::Shutdown::Write);
    let _ = downstream.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn the_control_bridge_relays_both_ways_and_passes_on_each_half_close() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control-http.vsock");
        let host_listener = UnixListener::bind(&path).unwrap();
        let guest_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let guest_port = guest_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            serve(
                move || host_listener.accept().map(|(stream, _)| OwnedFd::from(stream)),
                move || TcpStream::connect(("127.0.0.1", guest_port)),
            )
        });
        let guest_app = std::thread::spawn(move || {
            let (mut stream, _) = guest_listener.accept().unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            stream.write_all(b"reply to ").unwrap();
            stream.write_all(&request).unwrap();
        });
        let mut host_client = UnixStream::connect(&path).unwrap();
        host_client.write_all(b"cron request").unwrap();
        host_client.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        host_client.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "reply to cron request");
        guest_app.join().unwrap();
    }
}
