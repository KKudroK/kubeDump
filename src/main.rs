#[cfg(target_os = "linux")]
mod evidence;
#[cfg(target_os = "linux")]
mod report;
#[cfg(target_os = "linux")]
mod supervisor;

use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

const HELP: &str = "Usage: kubedump --pod <POD_UID> --output <NEW_DIR> [--extended]

Options:
  --pod <POD_UID>      Full UID of a Pod on the local node
  --output <NEW_DIR>   New collection output directory
  --extended           Include resident linked tmpfs pages in kernel collection
  -h, --help           Show this help
  -V, --version        Show the kubedump version";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Public,
    Pod,
    Kernel,
}

fn take_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    rest: &mut impl Iterator<Item = &'a str>,
) -> Result<&'a str, String> {
    let value = inline
        .or_else(|| rest.next())
        .ok_or_else(|| format!("missing value: {flag}"))?;
    if value.is_empty() || value.starts_with('-') {
        return Err(format!("invalid value: {flag}"));
    }
    Ok(value)
}

fn check_new_output(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!("output path already exists: {}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot inspect output path {}: {error}",
            path.display()
        )),
    }
}

fn run(args: &[&str]) -> Result<i32, String> {
    match args {
        [] | ["-h" | "--help"] => {
            println!("{HELP}");
            return Ok(0);
        }
        ["-V" | "--version"] => {
            println!("kubedump {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        _ => {}
    }
    let (mode, args) = match args {
        ["__pod", rest @ ..] => (Mode::Pod, rest),
        ["__kernel", rest @ ..] => (Mode::Kernel, rest),
        _ => (Mode::Public, args),
    };
    let mut rest = args.iter().copied();
    let mut pod = None;
    let mut output = None;
    let mut extended = false;
    while let Some(argument) = rest.next() {
        let (flag, inline) = match argument.split_once('=') {
            Some((flag, value)) => (flag, Some(value)),
            None => (argument, None),
        };
        match flag {
            "--pod" if mode != Mode::Kernel => {
                if pod.is_some() {
                    return Err("duplicate option: --pod".into());
                }
                let uid = take_value(flag, inline, &mut rest)?.to_ascii_lowercase();
                poddump::valid_uid(&uid)?;
                pod = Some(uid);
            }
            "--output" => {
                if output.is_some() {
                    return Err("duplicate option: --output".into());
                }
                output = Some(PathBuf::from(take_value(flag, inline, &mut rest)?));
            }
            "--extended" if mode != Mode::Pod && inline.is_none() => {
                if extended {
                    return Err("duplicate option: --extended".into());
                }
                extended = true;
            }
            _ => return Err(format!("unknown option: {argument}")),
        }
    }
    if mode != Mode::Kernel && pod.is_none() {
        return Err("--pod is required".into());
    }
    let output = output.ok_or("--output is required")?;
    check_new_output(&output)?;
    match mode {
        Mode::Public => {
            #[cfg(target_os = "linux")]
            {
                report::run(&pod.ok_or("--pod is required")?, &output, extended)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("collection requires Linux".into())
            }
        }
        Mode::Pod => match poddump::run(&pod.ok_or("--pod is required")?, &output) {
            Ok(code) => Ok(code),
            Err(error) => {
                eprintln!("PodDump: {error}");
                Ok(1)
            }
        },
        Mode::Kernel => match kerneldump::run(&output, extended) {
            Ok(code) => Ok(code),
            Err(error) => {
                eprintln!("kerneldump: {error}");
                Ok(1)
            }
        },
    }
}

fn main() {
    let args = env::args_os()
        .skip(1)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| "argument must be UTF-8".into())
        })
        .collect::<Result<Vec<_>, String>>();
    let result = args.and_then(|args| run(&args.iter().map(String::as_str).collect::<Vec<_>>()));
    std::process::exit(result.unwrap_or_else(|error| {
        eprintln!("kubedump: {error}");
        1
    }));
}
