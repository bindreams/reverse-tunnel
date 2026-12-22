//! Fixtures shared by unit tests of several modules.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

use tempfile::TempDir;

use crate::paths::Paths;

pub const CODE: &str = include_str!("../server/testdata/join-code.txt");

/// `code` as a chat client wraps it: lines of 40 characters, indented, with Windows line ends.
pub fn wrapped(code: &str) -> String {
    let lines: Vec<&str> = code
        .as_bytes()
        .chunks(40)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!("  {}\r\n", lines.join("\r\n  "))
}

/// A host's directories in a temp dir, with the config directory made.
pub fn host_dirs() -> (TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::testing(dir.path());
    fs::create_dir(&paths.config_dir).unwrap();
    (dir, paths)
}

/// A writer that records what `note` returns when its first byte arrives: what had happened by then.
pub struct NotesAtFirstWrite<T, F: Fn() -> T> {
    note: F,
    pub text: Vec<u8>,
    pub at_first_write: Option<T>,
}

impl<T, F: Fn() -> T> NotesAtFirstWrite<T, F> {
    pub fn new(note: F) -> Self {
        NotesAtFirstWrite {
            note,
            text: Vec::new(),
            at_first_write: None,
        }
    }
}

impl<T, F: Fn() -> T> Write for NotesAtFirstWrite<T, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.at_first_write.get_or_insert_with(&self.note);
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer whose other end is gone: every write fails with `BrokenPipe`.
pub struct Closed;

impl Write for Closed {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serves HTTP on a loopback port, one connection at a time, and returns the root URL. Each connection gets one request
/// answered, with the pieces `respond` gives for its method and path (one write each, until the client leaves), and is
/// closed.
pub fn serve_http_on_loopback<R>(respond: impl Fn(&str, &str) -> R + Send + 'static) -> String
where
    R: IntoIterator<Item = Vec<u8>>,
{
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let root = format!("http://{}", server.local_addr().unwrap());
    thread::spawn(move || {
        for conn in server.incoming() {
            let mut conn = conn.unwrap();
            let mut lines = BufReader::new(&conn).lines();
            let request = lines.next().unwrap().unwrap();
            // Read the whole request first: closing with unread input resets the connection.
            while !lines.next().unwrap().unwrap().is_empty() {}
            let mut words = request.split(' ');
            let (method, path) = (words.next().unwrap(), words.next().unwrap());
            // ureq drops a redirect's connection once it has the `Location` line, so a write can fail.
            let _ = respond(method, path)
                .into_iter()
                .try_for_each(|piece| conn.write_all(&piece));
        }
    });
    root
}
