use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

pub const MAX_SHRED_SIZE: usize = 1228;

/// Shreds arrive in bursts; a small buffer drops a burst whenever the
/// receive loop is descheduled.
const RECV_BUFFER_SIZE: usize = 64 * 1024 * 1024;
#[cfg(target_os = "linux")]
const BUSY_POLL_US: libc::c_int = 200;

/// Non-blocking UDP socket: the caller spins on `try_recv` while shreds flow
/// and parks in `wait_readable` when idle.
pub struct UdpShredListener {
    socket: UdpSocket,
}

impl UdpShredListener {
    pub fn bind(addr: &str) -> anyhow::Result<Self> {
        let addr: SocketAddr = addr.parse()?;
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        set_recv_buffer(&socket);
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        tracing::info!(
            %addr,
            recv_buffer = socket.recv_buffer_size().unwrap_or(0),
            "UDP shred listener bound"
        );
        Ok(Self {
            socket: socket.into(),
        })
    }

    /// Copy the next datagram into `buf`, or return `None` if none is queued.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            match self.socket.recv(buf) {
                Ok(len) => return Ok(Some(len)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Park until a datagram is queued or `timeout` elapses.
    pub fn wait_readable(&self, timeout: Duration) -> io::Result<()> {
        wait_readable(&self.socket, timeout)
    }

    pub fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

fn set_recv_buffer(socket: &Socket) {
    // SO_RCVBUFFORCE (needs CAP_NET_ADMIN) is not capped by net.core.rmem_max.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        let size = RECV_BUFFER_SIZE as libc::c_int;
        let set = |opt: libc::c_int, val: &libc::c_int| unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        set(libc::SO_BUSY_POLL, &BUSY_POLL_US);
        if set(libc::SO_RCVBUFFORCE, &size) == 0 {
            return;
        }
    }
    let _ = socket.set_recv_buffer_size(RECV_BUFFER_SIZE);
}

fn wait_readable(socket: &UdpSocket, timeout: Duration) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut fds = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        if unsafe { libc::poll(&mut fds, 1, timeout_ms) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, timeout);
        std::thread::sleep(Duration::from_micros(50));
    }
    Ok(())
}
