//! Command-line arguments and upload expiry settings.

use std::{
    ffi::{OsStr, OsString},
    num::NonZeroU64,
    path::PathBuf,
};

use crate::Result;

/// Help text for the single-file upload command.
pub const USAGE: &str = "Usage: send [--key <absolute-path>] [--] <file>\nSet SEND_URL to the Send server URL. Uses a running SSH agent unless --key is provided.";

/// The default six-hour expiry in seconds.
const DEFAULT_EXPIRY: NonZeroU64 = NonZeroU64::new(21_600).expect("default expiry is positive");

/// The operation requested by the user.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Print usage and exit successfully.
    Help,
    /// Upload the given file.
    Upload(Args),
}

/// The path and expiry for an upload.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// The source file on disk.
    pub path: PathBuf,
    /// The requested upload lifetime in seconds.
    pub expiry: NonZeroU64,
    /// The private key for an explicit upload without the agent.
    pub key: Option<PathBuf>,
}

/// Parse arguments after the executable name and read the supplied expiry override.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I, expiry: Option<&OsStr>) -> Result<Command> {
    let mut path = None;
    let mut key = None;
    let mut options = true;
    let mut invalid = false;
    let mut args = args.into_iter().peekable();
    while let Some(arg) = args.next() {
        if options {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help);
            }
            if arg == "--" {
                options = false;
                continue;
            }
            if arg == "--key" {
                if args
                    .peek()
                    .is_some_and(|arg| !arg.as_encoded_bytes().starts_with(b"-"))
                {
                    invalid |= key.is_some();
                    key = args.next().map(PathBuf::from);
                } else {
                    invalid = true;
                }
                continue;
            }
            if arg != "-" && arg.as_encoded_bytes().starts_with(b"-") {
                invalid = true;
                continue;
            }
        }
        if path.replace(PathBuf::from(arg)).is_some() {
            invalid = true;
        }
    }

    let path = path.filter(|_| !invalid).ok_or(USAGE)?;
    if key.as_ref().is_some_and(|key| !key.is_absolute()) {
        return Err("--key requires an absolute path".into());
    }
    let expiry = expiry.map_or(Ok(DEFAULT_EXPIRY), |value| {
        value
            .to_str()
            .and_then(|value| value.parse::<NonZeroU64>().ok())
            .ok_or("SEND_EXPIRY_SECS must be a positive integer")
    })?;
    Ok(Command::Upload(Args { path, expiry, key }))
}

#[cfg(test)]
mod tests {
    use super::{Args, Command, DEFAULT_EXPIRY, USAGE, parse};
    use std::{ffi::OsStr, num::NonZeroU64};

    /// Help takes precedence wherever it appears before `--`.
    #[test]
    fn help_anywhere_before_separator() {
        let cases: &[&[&str]] = &[&["-h"], &["file", "--unknown", "--help"]];
        for args in cases {
            let command = parse(args.iter().map(Into::into), Some(OsStr::new("invalid")));
            assert_eq!(command.expect("help is valid"), Command::Help);
        }
    }

    /// The separator allows a literal filename that looks like an option.
    #[test]
    fn separator_allows_option_like_filename() {
        let command = parse(["--", "--help"].map(Into::into), None).expect("upload command");
        assert_eq!(
            command,
            Command::Upload(Args {
                path: "--help".into(),
                expiry: DEFAULT_EXPIRY,
                key: None,
            })
        );
    }

    /// An upload requires exactly one filename and expected options.
    #[test]
    fn rejects_invalid_argument_lists() {
        let cases: &[&[&str]] = &[
            &[],
            &["--unknown"],
            &["file", "extra"],
            &["file", "--unknown"],
            &["file", "--key"],
            &["--key", "first", "--key", "second", "file"],
        ];
        for args in cases {
            let error = parse(args.iter().map(Into::into), None).expect_err("invalid arguments");
            assert_eq!(error.to_string(), USAGE);
        }
    }

    /// An explicit key path can appear before or after the upload path.
    #[test]
    fn accepts_absolute_key_path() {
        #[cfg(windows)]
        let key = r"C:\keys\test signer.pem";
        #[cfg(not(windows))]
        let key = "/keys/test signer.pem";
        for args in [["--key", key, "file"], ["file", "--key", key]] {
            let command = parse(args.map(Into::into), None).expect("absolute key path");
            assert_eq!(
                command,
                Command::Upload(Args {
                    path: "file".into(),
                    expiry: DEFAULT_EXPIRY,
                    key: Some(key.into()),
                })
            );
        }
    }

    /// Relative paths and unexpanded home references are rejected.
    #[test]
    fn rejects_relative_key_paths() {
        for key in ["key.pem", "./key.pem", "~/key.pem"] {
            let error =
                parse(["--key", key, "file"].map(Into::into), None).expect_err("relative key path");
            assert_eq!(error.to_string(), "--key requires an absolute path");
        }
    }

    /// The parsed upload arguments carry a positive custom expiry.
    #[test]
    fn parses_expiry_override() {
        let command =
            parse(["file"].map(Into::into), Some(OsStr::new("60"))).expect("valid expiry");
        assert_eq!(
            command,
            Command::Upload(Args {
                path: "file".into(),
                expiry: NonZeroU64::new(60).expect("positive expiry"),
                key: None,
            })
        );
    }

    /// A set expiry must be numeric, positive, and in range.
    #[test]
    fn rejects_invalid_expiry() {
        for value in ["0", "-1", "", "later", "18446744073709551616"] {
            let error = parse(["file"].map(Into::into), Some(OsStr::new(value)))
                .expect_err("invalid expiry");
            assert_eq!(
                error.to_string(),
                "SEND_EXPIRY_SECS must be a positive integer"
            );
        }
    }
}
