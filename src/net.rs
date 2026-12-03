//! Opening TCP connections, either directly or through a SOCKS5 / HTTP proxy.
//! The proxy is a global setting; the UI updates it with [`set_proxy`].

use crate::model::{Proxy, ProxyKind};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

static PROXY: Mutex<Option<Proxy>> = Mutex::new(None);

pub fn set_proxy(p: &Proxy) {
    let p = (p.kind != ProxyKind::None && !p.host.trim().is_empty()).then(|| p.clone());
    if let Ok(mut g) = PROXY.lock() {
        *g = p;
    }
}

/// The proxy in use, if any.
pub fn proxy() -> Option<Proxy> {
    PROXY.lock().ok().and_then(|g| g.clone())
}

/// Connect to `host:port` through the proxy.
pub fn via_proxy(p: &Proxy, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addr = (p.host.trim(), p.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot find the proxy server"))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot reach the proxy {}:{}: {e}", p.host, p.port)))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    match p.kind {
        ProxyKind::Socks5 => socks5(&mut s, p, host, port)?,
        ProxyKind::Http => http_connect(&mut s, p, host, port)?,
        ProxyKind::None => {}
    }
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

fn proxy_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, format!("proxy: {}", msg.into()))
}

fn socks5(s: &mut TcpStream, p: &Proxy, host: &str, port: u16) -> io::Result<()> {
    let with_auth = !p.user.is_empty();
    if with_auth {
        s.write_all(&[5, 2, 0, 2])?;
    } else {
        s.write_all(&[5, 1, 0])?;
    }
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    if r[0] != 5 {
        return Err(proxy_err("not a SOCKS5 proxy"));
    }
    match r[1] {
        0 => {}
        2 => {
            let (u, pw) = (p.user.as_bytes(), p.password.as_bytes());
            if u.len() > 255 || pw.len() > 255 {
                return Err(proxy_err("user name or password too long"));
            }
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u);
            m.push(pw.len() as u8);
            m.extend_from_slice(pw);
            s.write_all(&m)?;
            s.read_exact(&mut r)?;
            if r[1] != 0 {
                return Err(proxy_err("the proxy refused the user name or password"));
            }
        }
        _ => return Err(proxy_err("the proxy needs a login method PuirkleFTP does not support")),
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(proxy_err("host name too long"));
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[1] != 0 {
        let why = match head[1] {
            2 => "connection not allowed by the proxy",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused by the server",
            6 => "timed out",
            _ => "connection failed",
        };
        return Err(proxy_err(why));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            l[0] as usize
        }
        _ => return Err(proxy_err("bad reply")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest)?;
    Ok(())
}

fn http_connect(s: &mut TcpStream, p: &Proxy, host: &str, port: u16) -> io::Result<()> {
    let target = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if !p.user.is_empty() {
        let token = base64(format!("{}:{}", p.user, p.password).as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    // Read the reply headers byte by byte so we don't eat data meant for FTP/SSH.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b)? == 0 {
            return Err(proxy_err("connection closed"));
        }
        head.push(b[0]);
        if head.len() > 16 * 1024 {
            return Err(proxy_err("reply too long"));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        return Err(proxy_err(format!("refused: {}", status.trim())));
    }
    Ok(())
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_works() {
        assert_eq!(super::base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(super::base64(b"a"), "YQ==");
        assert_eq!(super::base64(b"ab"), "YWI=");
    }
}
