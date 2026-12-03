//! Import saved servers from FileZilla's Site Manager (sitemanager.xml).

use std::path::PathBuf;

use base64::Engine as _;

use crate::model::{Protocol, Site};

/// FileZilla's Site Manager file for this Windows user, if FileZilla was used.
pub fn default_file() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("FileZilla").join("sitemanager.xml")).filter(|p| p.is_file())
}

pub struct Imported {
    pub sites: Vec<Site>,
    /// Sites whose password could not be read (FileZilla's master password protects it).
    pub locked_passwords: usize,
    /// Sites with a protocol PuirkleFTP doesn't speak (skipped).
    pub skipped: usize,
}

pub fn import(xml: &str) -> Result<Imported, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("Not a FileZilla Site Manager file: {e}"))?;
    let root = doc.root_element();
    let servers = root
        .children()
        .find(|n| n.has_tag_name("Servers"))
        .ok_or("Not a FileZilla Site Manager file (no <Servers>).")?;
    let mut out = Imported { sites: Vec::new(), locked_passwords: 0, skipped: 0 };
    walk(servers, "", &mut out);
    Ok(out)
}

/// Sites can sit in folders; the folder names become part of the site name.
fn walk(node: roxmltree::Node, folder: &str, out: &mut Imported) {
    for n in node.children().filter(|n| n.is_element()) {
        if n.has_tag_name("Folder") {
            let name = n.children().find(|c| c.is_text()).and_then(|t| t.text()).unwrap_or("").trim();
            let path = if folder.is_empty() { name.to_string() } else { format!("{folder}/{name}") };
            walk(n, &path, out);
        } else if n.has_tag_name("Server") {
            match server(n, folder) {
                Some((site, locked)) => {
                    out.locked_passwords += locked as usize;
                    out.sites.push(site);
                }
                None => out.skipped += 1,
            }
        }
    }
}

fn child<'a>(n: roxmltree::Node<'a, 'a>, tag: &str) -> Option<roxmltree::Node<'a, 'a>> {
    n.children().find(|c| c.has_tag_name(tag))
}

fn text(n: roxmltree::Node, tag: &str) -> String {
    child(n, tag).and_then(|c| c.text()).unwrap_or("").trim().to_string()
}

fn server(n: roxmltree::Node, folder: &str) -> Option<(Site, bool)> {
    // FileZilla protocols: 0 FTP (TLS if possible), 1 SFTP, 3 FTPS implicit, 4 FTPS explicit, 6 plain FTP.
    let protocol = match text(n, "Protocol").as_str() {
        "" | "0" | "6" => Protocol::Ftp,
        "4" => Protocol::Ftps,
        "1" => Protocol::Sftp,
        _ => return None, // implicit FTPS, cloud storage and others
    };
    let host = text(n, "Host");
    if host.is_empty() {
        return None;
    }
    let port = text(n, "Port").parse().unwrap_or(protocol.default_port());
    // Logon type 0 = anonymous.
    let user = if text(n, "Logontype") == "0" { "anonymous".to_string() } else { text(n, "User") };
    let (password, locked) = match child(n, "Pass") {
        Some(p) => match p.attribute("encoding") {
            Some("base64") => {
                let raw = base64::engine::general_purpose::STANDARD.decode(p.text().unwrap_or("").trim()).unwrap_or_default();
                (String::from_utf8(raw).unwrap_or_default(), false)
            }
            Some("crypt") => (String::new(), true),
            _ => (p.text().unwrap_or("").to_string(), false),
        },
        None => (String::new(), false),
    };
    let name = text(n, "Name");
    let name = match (folder.is_empty(), name.is_empty()) {
        (_, true) => host.clone(),
        (true, false) => name,
        (false, false) => format!("{folder}/{name}"),
    };
    let site = Site {
        name,
        host,
        port,
        user,
        save_password: !password.is_empty(),
        password,
        protocol,
        remote_dir: remote_dir(&text(n, "RemoteDir")),
        local_dir: text(n, "LocalDir"),
        key_file: text(n, "Keyfile"),
        active_mode: text(n, "PasvMode") == "MODE_ACTIVE",
    };
    Some((site, locked))
}

/// FileZilla stores server folders as "<type> <prefix length> [prefix] <length> <name> …",
/// for example "1 0 4 home 4 user" for /home/user.
fn remote_dir(s: &str) -> String {
    let mut rest = s.trim_start();
    let next = |rest: &mut &str| -> Option<String> {
        let t = rest.trim_start();
        let end = t.find(' ').unwrap_or(t.len());
        let tok = t[..end].to_string();
        *rest = &t[end..];
        (!tok.is_empty()).then_some(tok)
    };
    let take = |rest: &mut &str, len: usize| -> Option<String> {
        let t = rest.strip_prefix(' ').unwrap_or(rest);
        let end = t.char_indices().nth(len).map(|(i, _)| i).unwrap_or(t.len());
        let s = t[..end].to_string();
        *rest = &t[end..];
        Some(s)
    };
    let Some(_kind) = next(&mut rest) else { return String::new() };
    let Some(prefix_len) = next(&mut rest).and_then(|t| t.parse::<usize>().ok()) else { return String::new() };
    if prefix_len > 0 {
        let _ = take(&mut rest, prefix_len);
    }
    let mut parts = Vec::new();
    while let Some(len) = next(&mut rest).and_then(|t| t.parse::<usize>().ok()) {
        match take(&mut rest, len) {
            Some(p) => parts.push(p),
            None => break,
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.0" platform="windows">
  <Servers>
    <Server>
      <Host>ftp.example.com</Host><Port>21</Port><Protocol>4</Protocol><Type>0</Type>
      <User>alice</User><Pass encoding="base64">czNjcmV0</Pass><Logontype>1</Logontype>
      <PasvMode>MODE_ACTIVE</PasvMode><Name>Website</Name>
      <LocalDir>C:\Web</LocalDir><RemoteDir>1 0 3 www 8 my files</RemoteDir>
    </Server>
    <Folder expanded="1">Work
      <Server>
        <Host>sftp.example.org</Host><Port>2222</Port><Protocol>1</Protocol>
        <User>bob</User><Pass encoding="crypt">xxxx</Pass><Logontype>1</Logontype><Name>Backup</Name>
        <Keyfile>C:\keys\id_ed25519</Keyfile>
      </Server>
      <Server><Host>s3.example</Host><Protocol>5</Protocol><Name>Cloud</Name></Server>
    </Folder>
    <Server><Host>mirror.example.net</Host><Protocol>0</Protocol><Logontype>0</Logontype><Name>Mirror</Name></Server>
  </Servers>
</FileZilla3>"#;

    #[test]
    fn imports_sites() {
        let r = import(XML).unwrap();
        assert_eq!(r.sites.len(), 3);
        assert_eq!((r.locked_passwords, r.skipped), (1, 1));
        let a = &r.sites[0];
        assert_eq!((a.name.as_str(), a.host.as_str(), a.port, a.user.as_str()), ("Website", "ftp.example.com", 21, "alice"));
        assert_eq!((a.protocol, a.password.as_str(), a.save_password, a.active_mode), (Protocol::Ftps, "s3cret", true, true));
        assert_eq!(a.remote_dir, "/www/my files");
        assert_eq!(a.local_dir, r"C:\Web");
        let b = &r.sites[1];
        assert_eq!((b.name.as_str(), b.protocol, b.port), ("Work/Backup", Protocol::Sftp, 2222));
        assert_eq!((b.password.as_str(), b.key_file.as_str()), ("", r"C:\keys\id_ed25519"));
        let c = &r.sites[2];
        assert_eq!((c.user.as_str(), c.protocol, c.port), ("anonymous", Protocol::Ftp, 21));
    }

    #[test]
    fn remote_dirs() {
        assert_eq!(remote_dir("1 0 4 home 4 user"), "/home/user");
        assert_eq!(remote_dir(""), "");
        assert_eq!(remote_dir("1 0"), "");
    }
}
