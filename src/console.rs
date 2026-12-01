use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::fs::OpenOptionsExt,
    },
};

enum Destination {
    File(RawFd),
    BorrowedStream(RawFd),
    Stream(File),
    Socket(RawFd),
}

impl Destination {
    fn descriptor(&self) -> RawFd {
        match self {
            Self::File(fd) | Self::BorrowedStream(fd) | Self::Socket(fd) => *fd,
            Self::Stream(file) => file.as_raw_fd(),
        }
    }
}

pub(crate) struct Console {
    destination: Destination,
    wait: bool,
}

impl Console {
    pub(crate) fn new(fd: RawFd, wait: bool) -> io::Result<Self> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let destination = match unsafe { stat.assume_init() }.st_mode & libc::S_IFMT {
            libc::S_IFIFO | libc::S_IFCHR => {
                // Reopen to get independent status flags. Changing the inherited
                // open file description would also change other writers' flags.
                OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                    .open(format!("/proc/self/fd/{fd}"))
                    .map_or(Destination::BorrowedStream(fd), Destination::Stream)
            }
            libc::S_IFSOCK => Destination::Socket(fd),
            // Preserve an inherited regular file's offset and append mode.
            _ => Destination::File(fd),
        };
        Ok(Self { destination, wait })
    }
}

fn writable(fd: RawFd, timeout: libc::c_int) -> io::Result<bool> {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor, 1, timeout) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    Ok(result != 0)
}

impl Write for Console {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let fd = self.destination.descriptor();
        let borrowed = matches!(self.destination, Destination::BorrowedStream(_));
        let bytes = if borrowed {
            &bytes[..bytes.len().min(libc::PIPE_BUF)]
        } else {
            bytes
        };
        loop {
            if crate::supervisor::display_interrupted() {
                return Err(io::Error::other("console output cancelled"));
            }
            // A still-writable inherited descriptor may fail to reopen after
            // a permission change. Poll it before writing a small block.
            if borrowed {
                if !writable(fd, if self.wait { 50 } else { 0 })? {
                    if self.wait {
                        continue;
                    }
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                if crate::supervisor::display_interrupted() {
                    return Err(io::Error::other("console output cancelled"));
                }
            }
            let written = unsafe {
                if matches!(self.destination, Destination::Socket(_)) {
                    libc::send(
                        fd,
                        bytes.as_ptr().cast(),
                        bytes.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    )
                } else {
                    libc::write(fd, bytes.as_ptr().cast(), bytes.len())
                }
            };
            if written >= 0 {
                return Ok(written as usize);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => (),
                io::ErrorKind::WouldBlock if self.wait => {
                    // Poll expires even if a signal arrived before the syscall.
                    writable(fd, 50)?;
                }
                _ => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn diagnostic(args: fmt::Arguments<'_>) {
    if let Ok(mut output) = Console::new(libc::STDERR_FILENO, false) {
        let _ = output.write_fmt(args);
    }
}
