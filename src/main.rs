#[cfg(target_os = "linux")]
mod evidence;
#[cfg(target_os = "linux")]
mod report;
#[cfg(target_os = "linux")]
mod supervisor;

use std::{
    collections::HashSet,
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

struct CollectionRequest {
    pods: Vec<String>,
    kernel: bool,
    extended: bool,
    output: PathBuf,
}

fn parse_request(mode: Mode, args: &[&str]) -> Result<CollectionRequest, String> {
    let mut rest = args.iter().copied();
    let mut pods = Vec::new();
    let mut seen = HashSet::new();
    let mut skip_pods = false;
    let mut kernel = mode != Mode::Pod;
    let mut output = None;
    let mut extended = false;
    while let Some(argument) = rest.next() {
        let (flag, inline) = match argument.split_once('=') {
            Some((flag, value)) => (flag, Some(value)),
            None => (argument, None),
        };
        match flag {
            "--pod" if mode != Mode::Kernel => {
                if mode == Mode::Pod && !pods.is_empty() {
                    return Err("duplicate option: --pod".into());
                }
                let value = take_value(flag, inline, &mut rest)?;
                if mode == Mode::Public && value == "none" {
                    if skip_pods {
                        return Err("duplicate option: --pod".into());
                    }
                    skip_pods = true;
                } else {
                    let uid = value.to_ascii_lowercase();
                    poddump::valid_uid(&uid)?;
                    if !seen.insert(uid.clone()) {
                        return Err("duplicate option: --pod".into());
                    }
                    pods.push(uid);
                }
            }
            "--kernel" if mode == Mode::Public => {
                if !kernel {
                    return Err("duplicate option: --kernel".into());
                }
                if take_value(flag, inline, &mut rest)? != "none" {
                    return Err("invalid value: --kernel (expected none)".into());
                }
                kernel = false;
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
    if skip_pods && !pods.is_empty() {
        return Err("--pod none cannot be combined with a Pod UID".into());
    }
    if mode != Mode::Kernel && pods.is_empty() && !skip_pods {
        return Err("--pod is required".into());
    }
    if extended && !kernel {
        return Err("--extended requires kernel collection".into());
    }
    if pods.is_empty() && !kernel {
        return Err("at least one collector must be selected".into());
    }
    Ok(CollectionRequest {
        pods,
        kernel,
        extended,
        output: output.ok_or("--output is required")?,
    })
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
    let CollectionRequest {
        pods,
        kernel,
        extended,
        output,
    } = parse_request(mode, args)?;
    check_new_output(&output)?;
    match mode {
        Mode::Public => {
            let ([uid], true) = (pods.as_slice(), kernel) else {
                return Err("this build only runs single-Pod and kernel collection".into());
            };
            #[cfg(target_os = "linux")]
            {
                report::run(uid, &output, extended)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = uid;
                Err("collection requires Linux".into())
            }
        }
        Mode::Pod => match poddump::run(&pods[0], &output) {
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
