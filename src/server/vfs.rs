//! Maps a user's virtual paths ("/shared/a.txt") onto the folders ("mounts")
//! they may see. The mount with the longest matching path wins, and its
//! permissions apply. Folders above the mount points that are not mounted
//! themselves are virtual: read-only and listing only the mount points.

use std::path::{Path, PathBuf};

use super::config::{normalize_vpath, Mount};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

impl Perms {
    const VIRTUAL: Perms = Perms { read: true, write: false, delete: false };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A real file or folder inside a mount (it may not exist yet).
    Real {
        path: PathBuf,
        /// Virtual path of the mount it belongs to.
        mount: String,
        /// True for the mount's own top folder, which cannot be renamed or deleted.
        is_mount_point: bool,
    },
    /// A folder that only exists to hold mount points.
    Virtual,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub node: Node,
    pub perms: Perms,
}

#[derive(Clone, Debug, Default)]
pub struct Vfs {
    mounts: Vec<Mount>,
}

/// The rest of `virt` below `mount`, or None if it is not inside it. Case-insensitive.
fn under<'a>(virt: &'a str, mount: &str) -> Option<&'a str> {
    if mount == "/" {
        return Some(virt.trim_start_matches('/'));
    }
    let head = virt.get(..mount.len())?;
    if !head.eq_ignore_ascii_case(mount) {
        return None;
    }
    match virt.as_bytes().get(mount.len()) {
        None => Some(""),
        Some(b'/') => Some(&virt[mount.len() + 1..]),
        Some(_) => None,
    }
}

/// A single file or folder name that cannot leave its folder.
fn safe_part(part: &str) -> bool {
    !part.chars().all(|c| c == '.') && !part.contains(['\\', ':', '\0'])
}

impl Vfs {
    /// Mount paths are cleaned up; bad or repeated ones are dropped (the first wins).
    pub fn new(mounts: Vec<Mount>) -> Self {
        let mut out: Vec<Mount> = Vec::new();
        for m in mounts {
            let Some(vp) = normalize_vpath(&m.virtual_path) else { continue };
            if m.real_path.trim().is_empty() || out.iter().any(|o| o.virtual_path.eq_ignore_ascii_case(&vp)) {
                continue;
            }
            out.push(Mount { virtual_path: vp, ..m });
        }
        Self { mounts: out }
    }

    #[cfg(test)]
    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// Find the real place for a clean virtual path ("/a/b"). None means "no such place".
    pub fn resolve(&self, virt: &str) -> Option<Resolved> {
        let best = self
            .mounts
            .iter()
            .filter_map(|m| under(virt, &m.virtual_path).map(|rest| (m, rest)))
            .max_by_key(|(m, _)| m.virtual_path.len());
        let Some((m, rest)) = best else {
            return self.has_mounts_below(virt).then_some(Resolved { node: Node::Virtual, perms: Perms::VIRTUAL });
        };
        let mut path = PathBuf::from(&m.real_path);
        for part in rest.split('/').filter(|p| !p.is_empty()) {
            if !safe_part(part) {
                return None;
            }
            path.push(part);
        }
        if !rest.is_empty() && !path.exists() && self.has_mounts_below(virt) {
            // e.g. "/a" when only "/" and "/a/b" are mounted and "/a" is not a real folder.
            return Some(Resolved { node: Node::Virtual, perms: Perms::VIRTUAL });
        }
        Some(Resolved {
            node: Node::Real { path, mount: m.virtual_path.clone(), is_mount_point: rest.is_empty() },
            perms: Perms { read: m.can_read, write: m.can_write, delete: m.can_delete },
        })
    }

    fn has_mounts_below(&self, virt: &str) -> bool {
        self.mounts.iter().any(|m| m.virtual_path != "/" && m.virtual_path.len() > virt.len() && under(&m.virtual_path, virt).is_some())
    }

    /// Names of the folders directly inside `virt` that lead to mount points,
    /// with the real folder when that name is itself a mount point.
    pub fn child_mounts(&self, virt: &str) -> Vec<(String, Option<&Path>)> {
        let mut out: Vec<(String, Option<&Path>)> = Vec::new();
        for m in &self.mounts {
            if m.virtual_path == "/" || m.virtual_path.len() <= virt.len() {
                continue;
            }
            let Some(rest) = under(&m.virtual_path, virt) else { continue };
            let name = rest.split('/').next().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let direct = !rest.contains('/');
            match out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
                Some(e) => {
                    if direct {
                        e.1 = Some(Path::new(&m.real_path));
                    }
                }
                None => out.push((name.to_string(), direct.then(|| Path::new(&m.real_path)))),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn mount(vp: &str, real: &Path, r: bool, w: bool, d: bool) -> Mount {
        Mount { virtual_path: vp.into(), real_path: real.display().to_string(), can_read: r, can_write: w, can_delete: d }
    }

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("puirkle-vfs-{}-{name}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn longest_prefix_and_permissions() {
        let (a, b, c) = (temp("a"), temp("b"), temp("c"));
        let v = Vfs::new(vec![
            mount("/", &a, true, false, false),
            mount("/shared", &b, true, true, false),
            mount("/shared/deep/", &c, true, true, true),
        ]);
        let r = v.resolve("/shared/x.txt").unwrap();
        assert_eq!(r.node, Node::Real { path: b.join("x.txt"), mount: "/shared".into(), is_mount_point: false });
        assert_eq!(r.perms, Perms { read: true, write: true, delete: false });
        let r = v.resolve("/shared/deep/y").unwrap();
        assert_eq!(r.node, Node::Real { path: c.join("y"), mount: "/shared/deep".into(), is_mount_point: false });
        assert!(r.perms.delete);
        let r = v.resolve("/sharedX").unwrap();
        assert_eq!(r.node, Node::Real { path: a.join("sharedX"), mount: "/".into(), is_mount_point: false });
        assert!(!r.perms.write);
        // Case does not matter on Windows.
        let r = v.resolve("/SHARED/x.txt").unwrap();
        assert!(matches!(r.node, Node::Real { ref mount, .. } if mount == "/shared"));
        // Mount points are flagged.
        assert!(matches!(v.resolve("/shared").unwrap().node, Node::Real { is_mount_point: true, .. }));
        assert!(matches!(v.resolve("/").unwrap().node, Node::Real { is_mount_point: true, .. }));
        // "/" lists the "shared" mount point next to its own files.
        let kids = v.child_mounts("/");
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0].0, "shared");
        assert_eq!(kids[0].1, Some(b.as_path()));
    }

    #[test]
    fn refuses_escapes() {
        let a = temp("esc");
        let v = Vfs::new(vec![mount("/", &a, true, true, true), mount("/x/../y", &a, true, true, true)]);
        assert_eq!(v.mounts().len(), 1, "bad mount path dropped");
        for bad in ["/..", "/a/../..", "/a\\..\\b", "/c:", "/c:/windows", "/a\0b", "/...", "/sub/.."] {
            assert!(v.resolve(bad).is_none(), "{bad:?} should be refused");
        }
        assert!(v.resolve("/fine/name.txt").is_some());
    }

    #[test]
    fn virtual_root_lists_mount_points() {
        let (a, b) = (temp("va"), temp("vb"));
        let v = Vfs::new(vec![mount("/docs", &a, true, true, false), mount("/pub/files", &b, true, false, false)]);
        let root = v.resolve("/").unwrap();
        assert_eq!(root.node, Node::Virtual);
        assert!(root.perms.read && !root.perms.write && !root.perms.delete);
        let names: Vec<String> = v.child_mounts("/").into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["docs".to_string(), "pub".to_string()]);
        assert_eq!(v.resolve("/pub").unwrap().node, Node::Virtual);
        let pubs = v.child_mounts("/pub");
        assert_eq!(pubs, vec![("files".to_string(), Some(b.as_path()))]);
        assert!(v.resolve("/nothing").is_none());
        assert!(v.resolve("/docs/new.txt").unwrap().perms.write);
    }

    #[test]
    fn virtual_folder_between_mounts() {
        let (a, b) = (temp("ra"), temp("rb"));
        let v = Vfs::new(vec![mount("/", &a, true, true, true), mount("/not-real/inner", &b, true, true, true)]);
        assert_eq!(v.resolve("/not-real").unwrap().node, Node::Virtual);
        assert_eq!(v.child_mounts("/").into_iter().map(|(n, _)| n).collect::<Vec<_>>(), vec!["not-real"]);
    }
}
