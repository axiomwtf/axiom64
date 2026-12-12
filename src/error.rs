use std::fmt;

#[derive(Debug)]
pub enum Error {
    Rng(getrandom::Error),
    Io(std::io::Error),
    Kdf(argon2::Error),
    ShortSource { got: usize, need: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rng(e) => write!(f, "entropy source failure: {e}"),
            Error::Io(e) => write!(f, "i/o failure: {e}"),
            Error::Kdf(e) => write!(f, "kdf failure: {e}"),
            Error::ShortSource { got, need } => {
                write!(f, "entropy source ended early: got {got} bytes, need {need}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<getrandom::Error> for Error {
    fn from(e: getrandom::Error) -> Self {
        Error::Rng(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<argon2::Error> for Error {
    fn from(e: argon2::Error) -> Self {
        Error::Kdf(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
