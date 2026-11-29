use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
};

pub fn open_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::other("expected a regular output file"))
    }
}

pub fn has_pod_memory(dir: &Path, manifest: Option<&Value>) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        let (basename, partial) = if let Some(name) = name.strip_suffix(".core") {
            (name, false)
        } else if let Some(name) = name.strip_suffix(".core.partial") {
            (name, true)
        } else {
            return false;
        };
        if !basename
            .split_once('_')
            .is_some_and(|(pid, start)| pid.parse::<u32>().is_ok() && start.parse::<u64>().is_ok())
        {
            return false;
        }
        let spans = if partial {
            manifest
                .and_then(|m| m["processes"].as_array())
                .and_then(|rows| {
                    rows.iter()
                        .find(|row| row["partial_file"].as_str() == Some(name))
                })
                .and_then(|row| row["details"]["coverage"]["captured_runs"].as_array())
                .map(Vec::as_slice)
        } else {
            None
        };
        open_file(&entry.path())
            .ok()
            .and_then(|file| core_memory(&file, partial, spans))
            .is_some()
    })
}

fn core_memory(file: &File, partial: bool, spans: Option<&[Value]>) -> Option<()> {
    let len = file.metadata().ok()?.len();
    let mut elf = [0; 64];
    file.read_exact_at(&mut elf, 0).ok()?;
    if &elf[..7] != b"\x7fELF\x02\x01\x01"
        || u16::from_le_bytes(elf[16..18].try_into().ok()?) != 4
        || !matches!(u16::from_le_bytes(elf[18..20].try_into().ok()?), 62 | 183)
        || u16::from_le_bytes(elf[54..56].try_into().ok()?) != 56
    {
        return None;
    }
    let mut phoff = u64::from_le_bytes(elf[32..40].try_into().ok()?);
    let mut section_end = 0;
    let phnum = match u16::from_le_bytes(elf[56..58].try_into().ok()?) {
        0xffff => {
            let shoff = u64::from_le_bytes(elf[40..48].try_into().ok()?);
            let mut shdr = [0; 64];
            section_end = shoff.checked_add(shdr.len() as u64)?;
            file.read_exact_at(&mut shdr, shoff).ok()?;
            u32::from_le_bytes(shdr[44..48].try_into().ok()?) as u64
        }
        count => u64::from(count),
    };
    let table_end = phoff.checked_add(phnum * 56)?;
    if phoff < 64 || table_end > len || phnum > 524_288 {
        return None;
    }
    // PodDump creates one PT_LOAD per captured run, including captured zero holes.
    // A partial core without coverage must contain readable, nonzero payload.
    let mut phdr = [0; 56];
    let mut payload_start = table_end.max(section_end);
    while phoff < table_end {
        file.read_exact_at(&mut phdr, phoff).ok()?;
        phoff += 56;
        if crate::supervisor::cancellation().is_some() {
            return None;
        }
        let kind = u32::from_le_bytes(phdr[..4].try_into().ok()?);
        let off = u64::from_le_bytes(phdr[8..16].try_into().ok()?);
        let size = u64::from_le_bytes(phdr[32..40].try_into().ok()?);
        if kind == 4 {
            // The original writer places PT_NOTE before all PT_LOAD entries.
            payload_start = payload_start.max(off.checked_add(size)?);
        }
        let mem_size = u64::from_le_bytes(phdr[40..48].try_into().ok()?);
        if kind != 1
            || size == 0
            || size != mem_size
            || off < payload_start
            || off > len
            || size > len - off
        {
            continue;
        }
        let vaddr = u64::from_le_bytes(phdr[16..24].try_into().ok()?);
        let end = vaddr.checked_add(size)?;
        if spans.map_or_else(
            || !partial || contains_data(file, off, size),
            |spans| {
                // The collector writes both lists in ascending virtual address order.
                spans
                    .binary_search_by_key(&vaddr, |span| span["start"].as_u64().unwrap_or(0))
                    .is_ok_and(|i| {
                        spans[i]["end"].as_u64() == Some(end)
                            && spans[i]["file_offset"].as_u64() == Some(off)
                    })
            },
        ) {
            return Some(());
        }
    }
    None
}

fn contains_data(file: &File, mut offset: u64, size: u64) -> bool {
    use std::os::fd::AsRawFd;
    let end = offset + size;
    let mut chunk = [0; 8192];
    while offset < end && crate::supervisor::cancellation().is_none() {
        let data = unsafe { libc::lseek(file.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        if data >= 0 {
            offset = data as u64;
            if offset >= end {
                return false;
            }
        } else if io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO) {
            return false;
        }
        let len = (end - offset).min(chunk.len() as u64) as usize;
        if file.read_exact_at(&mut chunk[..len], offset).is_err() {
            return false;
        }
        if chunk[..len].iter().any(|&byte| byte != 0) {
            return true;
        }
        offset += len as u64;
    }
    false
}

pub fn has_kernel_memory(dir: &Path, manifest: Option<&Value>) -> bool {
    let names: &[_] = match manifest.and_then(|m| m.get("artifact")) {
        Some(Value::String(name))
            if matches!(name.as_str(), "memory.lime" | "memory.lime.partial") =>
        {
            &[name.as_str()]
        }
        Some(_) => return false,
        None => &["memory.lime", "memory.lime.partial"],
    };
    let files: Vec<_> = names
        .iter()
        .filter_map(|name| {
            let file = open_file(&dir.join(name)).ok()?;
            let len = file.metadata().ok()?.len();
            Some((file, len))
        })
        .collect();
    let Ok(ledger) = open_file(&dir.join("ranges.jsonl")) else {
        return false;
    };
    if files.is_empty() {
        return false;
    }
    let mut reader = BufReader::new(ledger);
    let mut line = Vec::new();
    loop {
        line.clear();
        // Same newline-inclusive limit used by the collector's range ledger.
        let Ok(read) = (&mut reader)
            .take(kerneldump::RANGE_RECORD_LIMIT as u64)
            .read_until(b'\n', &mut line)
        else {
            return false;
        };
        if read == 0 || !line.ends_with(b"\n") || crate::supervisor::cancellation().is_some() {
            return false;
        }
        let Ok(row) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        if row["status"] == "selected"
            && files
                .iter()
                .any(|(file, len)| lime_range(file, *len, &row).is_some())
        {
            return true;
        }
    }
}

fn lime_range(file: &File, file_len: u64, row: &Value) -> Option<()> {
    let start = row["physical_start"].as_u64()?;
    let size = row["bytes"].as_u64()?;
    let offset = row["file_offset"].as_u64()?;
    let sha = row["sha256"].as_str()?;
    let body = offset.checked_add(32)?;
    let end = body.checked_add(size)?;
    if end > file_len
        || size == 0
        || size > 4 * 1024 * 1024
        || !start.is_multiple_of(kerneldump::PAGE)
        || !size.is_multiple_of(kerneldump::PAGE)
        || sha.len() != 64
    {
        return None;
    }
    let mut header = [0; 32];
    file.read_exact_at(&mut header, offset).ok()?;
    if header != kerneldump::lime_header(start, size).ok()? {
        return None;
    }
    // Stream the digest so an oversized record can't allocate its claimed size.
    let mut digest = Sha256::new();
    let mut chunk = [0; 8192];
    let mut at = body;
    while at < end {
        if crate::supervisor::cancellation().is_some() {
            return None;
        }
        let len = (end - at).min(chunk.len() as u64) as usize;
        file.read_exact_at(&mut chunk[..len], at).ok()?;
        digest.update(&chunk[..len]);
        at += len as u64;
    }
    (format!("{:x}", digest.finalize()) == sha).then_some(())
}
