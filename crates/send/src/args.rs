//! Command-line arguments and upload expiry settings.

use std::{
    ffi::{OsStr, OsString},
    num::NonZeroU64,
    path::PathBuf,
};

use crate::Result;

/// Help text for the single-file upload command.
pub const USAGE: &str = "Usage: send [--] <file>\nUses the SSH Host send entry. SEND_URL can override the HTTPS endpoint.";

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
}

/// Parse arguments after the executable name and read the supplied expiry override.
pub fn parse<I: IntoIterator<Item = OsString>>(args: I, expiry: Option<&OsStr>) -> Result<Command> {
    let mut path = None;
    let mut options = true;
    let mut invalid = false;
    for arg in args {
        if options {
            if arg == "-h" || arg == "--help" {
                return Ok(Command::Help);
            }
            if arg == "--" {
                options = false;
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
    let expiry = expiry.map_or(Ok(DEFAULT_EXPIRY), |value| {
        value
            .to_str()
            .and_then(|value| value.parse::<NonZeroU64>().ok())
            .ok_or("SEND_EXPIRY_SECS must be a positive integer")
    })?;
    Ok(Command::Upload(Args { path, expiry }))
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
        ];
        for args in cases {
            let error = parse(args.iter().map(Into::into), None).expect_err("invalid arguments");
            assert_eq!(error.to_string(), USAGE);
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
