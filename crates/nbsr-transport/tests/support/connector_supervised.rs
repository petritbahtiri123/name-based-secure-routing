//! Private process-supervisor transport; never registration authority.
use std::io::{self, BufRead, Read, Write};
pub struct Input(Vec<u8>);
impl Input {
    pub fn new() -> Self {
        Self(Vec::new())
    }
}
impl Write for Input {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.0.len() + b.len() > 131072 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend(b);
        while let Some(end) = self.0.iter().position(|x| *x == b'\n') {
            let row = self.0.drain(..=end).collect::<Vec<_>>();
            print!(
                "S4_GO_CONFIG {}",
                std::str::from_utf8(&row).map_err(|_| io::ErrorKind::InvalidData)?
            );
            io::stdout().flush()?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}
pub struct Output(Vec<u8>);
impl Output {
    pub fn new() -> Self {
        Self(Vec::new())
    }
}
impl Read for Output {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let a = self.fill_buf()?;
        let n = b.len().min(a.len());
        b[..n].copy_from_slice(&a[..n]);
        self.consume(n);
        Ok(n)
    }
}
impl BufRead for Output {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.0.is_empty() {
            println!("S4_GO_READ");
            io::stdout().flush()?;
            let n = io::stdin()
                .lock()
                .take(131073)
                .read_until(b'\n', &mut self.0)?;
            if n == 0 || n > 131072 || self.0.last() != Some(&b'\n') {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(&self.0)
    }
    fn consume(&mut self, n: usize) {
        self.0.drain(..n);
    }
}
pub fn finish() {
    println!("S4_GO_EXIT");
    io::stdout().flush().unwrap();
    let mut s = String::new();
    io::stdin().lock().take(128).read_line(&mut s).unwrap();
    assert_eq!(s.trim(), "S4_GO_EXIT_OK");
}
