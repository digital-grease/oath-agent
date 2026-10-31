//! Wheels made on the spot, for tests of the packages a person adds for a
//! folder's kernels: a directory of them is what `oath python add --wheels`
//! resolves and installs from, asking no index, so no test reaches the network.
//!
//! Shared by the execution, runtime and CLI tests by path. A wheel is a zip
//! archive; these are stored, not compressed, with a fixed time, so the
//! same wheel is the same bytes and the same hash on every run.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// One package: its distribution name, version, the requirements it
/// declares, and its files, by path within the wheel.
pub(crate) struct Wheel<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) requires: &'a [&'a str],
    pub(crate) files: &'a [(&'a str, &'a str)],
}

impl Wheel<'_> {
    /// A package of one module, `module/__init__.py` holding `source`.
    #[must_use]
    pub(crate) fn module<'a>(
        name: &'a str,
        version: &'a str,
        files: &'a [(&'a str, &'a str)],
    ) -> Wheel<'a> {
        Wheel {
            name,
            version,
            requires: &[],
            files,
        }
    }

    /// Write it into `dir`, returning its path.
    pub(crate) fn write(&self, dir: &Path) -> PathBuf {
        let stem = self.name.replace('-', "_");
        let info = format!("{stem}-{}.dist-info", self.version);
        let mut entries: Vec<(String, Vec<u8>)> = self
            .files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
            .collect();
        let mut metadata = format!(
            "Metadata-Version: 2.1\nName: {}\nVersion: {}\n",
            self.name, self.version
        );
        for requirement in self.requires {
            metadata.push_str(&format!("Requires-Dist: {requirement}\n"));
        }
        entries.push((format!("{info}/METADATA"), metadata.into_bytes()));
        entries.push((
            format!("{info}/WHEEL"),
            b"Wheel-Version: 1.0\nGenerator: oath-tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
                .to_vec(),
        ));
        let mut record = String::new();
        for (path, _) in &entries {
            record.push_str(&format!("{path},,\n"));
        }
        record.push_str(&format!("{info}/RECORD,,\n"));
        entries.push((format!("{info}/RECORD"), record.into_bytes()));
        let path = dir.join(format!("{stem}-{}-py3-none-any.whl", self.version));
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(&path, zip(&entries)).unwrap();
        path
    }
}

/// A source archive only, which a wheels-only install refuses.
pub(crate) fn sdist(dir: &Path, name: &str, version: &str) -> PathBuf {
    let path = dir.join(format!("{name}-{version}.tar.gz"));
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(&path, b"not a wheel").unwrap();
    path
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// A stored zip archive of `entries`, dated 1 January 2020.
fn zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    const TIME: u16 = 0;
    const DATE: u16 = ((2020 - 1980) << 9) | (1 << 5) | 1;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).unwrap();
        let crc = crc32(data);
        let size = u32::try_from(data.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&TIME.to_le_bytes());
        out.extend_from_slice(&DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        // Made by Unix, so the mode below is read as one.
        central.extend_from_slice(&0x0314u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&TIME.to_le_bytes());
        central.extend_from_slice(&DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0o100_644u32.wrapping_shl(16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let start = u32::try_from(out.len()).unwrap();
    let count = u16::try_from(entries.len()).unwrap();
    let central_len = u32::try_from(central.len()).unwrap();
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}
