#![deny(unsafe_code)]

use std::collections::HashSet;
use std::io::Write;
use std::{fs::File, io::Read};

use age::{
    armor::ArmoredReader, armor::ArmoredWriter, armor::Format, DecryptError as RageDecryptError,
    EncryptError as RageEncryptError, Encryptor, Identity, Recipient,
};
use age_core::format::{FileKey, Stanza};
use pyo3::{
    create_exception,
    exceptions::{PyException, PyTypeError},
    prelude::*,
    py_run,
    types::PyBytes,
    Borrowed,
};
use pyo3_file::PyFileLikeObject;

mod passphrase;
mod plugin;
mod pq;
mod ssh;
mod tag;
mod tagpq;
mod x25519;

// These exceptions are raised by the `pyrage.[x25519|ssh|plugin|tag|tagpq|pq]` APIs,
// where appropriate.
create_exception!(pyrage, RecipientError, PyException);
create_exception!(pyrage, IdentityError, PyException);

// This is a wrapper trait for age's `Recipient`, providing trait downcasting.
//
// We need this so that we can pass multiple different types of recipients
// into the Python-level `encrypt` API.
//
// `Send` is required so that recipients can be moved across a GIL release.
trait PyrageRecipient: Recipient + Send {
    fn as_recipient(self: Box<Self>) -> Box<dyn Recipient>;
}

// This is a wrapper trait for age's `Identity`, providing trait downcasting.
//
// We need this so that we can pass multiple different types of identities
// into the Python-level `decrypt` API.
//
// `Send` is required so that identities can be moved across a GIL release.
trait PyrageIdentity: Identity + Send {
    fn as_identity(&self) -> &dyn Identity;
}

// This macro generates two trait impls for each passed in type:
//
// * An age `Receipient` impl, using the underlying trait impl.
// * A `PyrageRecipient` impl, by consuming the instance and downcasting.
macro_rules! recipient_traits {
    ($($t:ty),+) => {
        $(
            impl Recipient for $t {
                fn wrap_file_key(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, HashSet<String>), RageEncryptError> {
                    self.0.wrap_file_key(file_key)
                }
            }

            impl PyrageRecipient for $t {
                fn as_recipient(self: Box<Self>) -> Box<dyn Recipient> {
                    self as Box<dyn Recipient + Send>
                }
            }
        )*
    }
}

recipient_traits!(
    pq::Recipient,
    ssh::Recipient,
    tag::Recipient,
    tagpq::Recipient,
    x25519::Recipient,
    plugin::RecipientPluginV1
);

// This macro generates two trait impls for each passed in type:
//
// * An age `Identity` impl, using the underlying trait impl.
// * A `PyrageIdentity` impl, by borrowing the instance and downcasting.
macro_rules! identity_traits {
    ($($t:ty),+) => {
        $(
            impl Identity for $t {
                fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, RageDecryptError>> {
                    self.0.unwrap_stanza(stanza)
                }
            }

            impl PyrageIdentity for $t {
                fn as_identity(&self) -> &dyn Identity {
                    self as &dyn Identity
                }
            }
        )*
    }
}

identity_traits!(
    pq::Identity,
    ssh::Identity,
    x25519::Identity,
    plugin::IdentityPluginV1
);

// This is where the magic happens, and why we need to do the trait dance
// above: `FromPyObject` is a third-party trait, so we need to implement it
// for `Box<dyn PyrageRecipient>` instead of `Box<dyn Recipient>`.
//
// The implementation itself is straightforward: we try to turn the
// `PyAny` into each concrete recipient type, which we then perform the trait
// cast on.
impl<'py> FromPyObject<'_, 'py> for Box<dyn PyrageRecipient> {
    type Error = PyErr;

    fn extract(ob: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(recipient) = ob.extract::<x25519::Recipient>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else if let Ok(recipient) = ob.extract::<pq::Recipient>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else if let Ok(recipient) = ob.extract::<tag::Recipient>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else if let Ok(recipient) = ob.extract::<tagpq::Recipient>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else if let Ok(recipient) = ob.extract::<ssh::Recipient>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else if let Ok(recipient) = ob.extract::<plugin::RecipientPluginV1>() {
            Ok(Box::new(recipient) as Box<dyn PyrageRecipient>)
        } else {
            Err(PyTypeError::new_err(
                "invalid type (expected a recipient type)",
            ))
        }
    }
}

// Similar to the above: we try to turn the `PyAny` into a concrete identity type,
// which we then perform the trait cast on.
impl<'py> FromPyObject<'_, 'py> for Box<dyn PyrageIdentity> {
    type Error = PyErr;

    fn extract(ob: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(identity) = ob.extract::<x25519::Identity>() {
            Ok(Box::new(identity) as Box<dyn PyrageIdentity>)
        } else if let Ok(identity) = ob.extract::<pq::Identity>() {
            Ok(Box::new(identity) as Box<dyn PyrageIdentity>)
        } else if let Ok(identity) = ob.extract::<ssh::Identity>() {
            Ok(Box::new(identity) as Box<dyn PyrageIdentity>)
        } else if let Ok(identity) = ob.extract::<plugin::IdentityPluginV1>() {
            Ok(Box::new(identity) as Box<dyn PyrageIdentity>)
        } else {
            Err(PyTypeError::new_err(
                "invalid type (expected an identity type)",
            ))
        }
    }
}

create_exception!(pyrage, EncryptError, PyException);

#[pyfunction]
#[pyo3(signature = (plaintext, recipients, armored=false))]
fn encrypt<'p>(
    py: Python<'p>,
    plaintext: &[u8],
    recipients: Vec<Box<dyn PyrageRecipient>>,
    armored: bool,
) -> PyResult<Bound<'p, PyBytes>> {
    let encrypted = py.detach(|| {
        // This turns each `dyn PyrageRecipient` into a `dyn Recipient`, which
        // is what the underlying `age` API expects.
        let recipients = recipients
            .into_iter()
            .map(|pr| pr.as_recipient())
            .collect::<Vec<_>>();

        let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
            .map_err(|e| EncryptError::new_err(e.to_string()))?;
        let mut encrypted = vec![];

        let mut writer = match armored {
            true => encryptor
                .wrap_output(ArmoredWriter::wrap_output(
                    &mut encrypted,
                    Format::AsciiArmor,
                )?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
            false => encryptor
                .wrap_output(ArmoredWriter::wrap_output(&mut encrypted, Format::Binary)?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
        };

        writer
            .write_all(plaintext)
            .map_err(|e| EncryptError::new_err(e.to_string()))?;
        writer
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        PyResult::Ok(encrypted)
    })?;

    // TODO: Avoid this copy. Maybe PyBytes::new_with?
    Ok(PyBytes::new(py, &encrypted))
}

#[pyfunction]
#[pyo3(signature = (infile, outfile, recipients, armored=false))]
fn encrypt_file(
    py: Python<'_>,
    infile: String,
    outfile: String,
    recipients: Vec<Box<dyn PyrageRecipient>>,
    armored: bool,
) -> PyResult<()> {
    py.detach(|| {
        // This turns each `dyn PyrageRecipient` into a `dyn Recipient`, which
        // is what the underlying `age` API expects.
        let recipients = recipients
            .into_iter()
            .map(|pr| pr.as_recipient())
            .collect::<Vec<_>>();

        let reader = File::open(infile)?;
        let writer = File::create(outfile)?;

        let mut reader = std::io::BufReader::new(reader);
        let mut writer = std::io::BufWriter::new(writer);

        let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        let mut writer = match armored {
            true => encryptor
                .wrap_output(ArmoredWriter::wrap_output(&mut writer, Format::AsciiArmor)?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
            false => encryptor
                .wrap_output(ArmoredWriter::wrap_output(&mut writer, Format::Binary)?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
        };

        std::io::copy(&mut reader, &mut writer)
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        writer
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        Ok(())
    })
}

create_exception!(pyrage, DecryptError, PyException);

#[pyfunction]
fn decrypt<'p>(
    py: Python<'p>,
    ciphertext: &[u8],
    identities: Vec<Box<dyn PyrageIdentity>>,
) -> PyResult<Bound<'p, PyBytes>> {
    let decrypted = py.detach(move || {
        let identities = identities.iter().map(|pi| pi.as_ref().as_identity());

        let decryptor = age::Decryptor::new(ArmoredReader::new(ciphertext))
            .map_err(|e| DecryptError::new_err(e.to_string()))?;

        let mut decrypted = vec![];
        let mut reader = decryptor
            .decrypt(identities)
            .map_err(|e| DecryptError::new_err(e.to_string()))?;
        reader
            .read_to_end(&mut decrypted)
            .map_err(|e| DecryptError::new_err(e.to_string()))?;

        PyResult::Ok(decrypted)
    })?;

    // TODO: Avoid this copy. Maybe PyBytes::new_with?
    Ok(PyBytes::new(py, &decrypted))
}

#[pyfunction]
fn decrypt_file(
    py: Python<'_>,
    infile: String,
    outfile: String,
    identities: Vec<Box<dyn PyrageIdentity>>,
) -> PyResult<()> {
    py.detach(move || {
        let identities = identities.iter().map(|pi| pi.as_ref().as_identity());

        let reader = File::open(infile)?;
        let writer = File::create(outfile)?;

        let reader = std::io::BufReader::new(reader);
        let mut writer = std::io::BufWriter::new(writer);

        let decryptor = age::Decryptor::new_buffered(ArmoredReader::new(reader))
            .map_err(|e| DecryptError::new_err(e.to_string()))?;

        let mut reader = decryptor
            .decrypt(identities)
            .map_err(|e| DecryptError::new_err(e.to_string()))?;

        std::io::copy(&mut reader, &mut writer)?;

        Ok(())
    })
}

fn from_pyobject(file: Py<PyAny>, read_only: bool) -> PyResult<PyFileLikeObject> {
    // is a file-like
    PyFileLikeObject::with_requirements(file, read_only, !read_only, false, false)
}

// NOTE: `PyFileLikeObject` re-acquires the GIL for each read/write, so the
// crypto work in the `_io` variants still runs with the GIL released.
#[pyfunction]
#[pyo3(signature = (reader, writer, recipients, armored=false))]
fn encrypt_io(
    py: Python<'_>,
    reader: Py<PyAny>,
    writer: Py<PyAny>,
    recipients: Vec<Box<dyn PyrageRecipient>>,
    armored: bool,
) -> PyResult<()> {
    // The file-likes are created (and dropped) while holding the GIL; only
    // borrows of them cross into the detached section.
    let reader = from_pyobject(reader, true)?;
    let writer = from_pyobject(writer, false)?;
    let mut reader = std::io::BufReader::new(reader);
    let mut writer = std::io::BufWriter::new(writer);

    py.detach(|| {
        // This turns each `dyn PyrageRecipient` into a `dyn Recipient`, which
        // is what the underlying `age` API expects.
        let recipients = recipients
            .into_iter()
            .map(|pr| pr.as_recipient())
            .collect::<Vec<_>>();

        let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref()))
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        let mut writer = match armored {
            true => encryptor
                .wrap_output(ArmoredWriter::wrap_output(&mut writer, Format::AsciiArmor)?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
            false => encryptor
                .wrap_output(ArmoredWriter::wrap_output(&mut writer, Format::Binary)?)
                .map_err(|e| EncryptError::new_err(e.to_string()))?,
        };

        std::io::copy(&mut reader, &mut writer)
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        writer
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?
            .finish()
            .map_err(|e| EncryptError::new_err(e.to_string()))?;

        Ok(())
    })
}

#[pyfunction]
fn decrypt_io(
    py: Python<'_>,
    reader: Py<PyAny>,
    writer: Py<PyAny>,
    identities: Vec<Box<dyn PyrageIdentity>>,
) -> PyResult<()> {
    // See `encrypt_io`: the file-likes never get dropped without the GIL.
    let reader = from_pyobject(reader, true)?;
    let writer = from_pyobject(writer, false)?;
    let mut reader = std::io::BufReader::new(reader);
    let mut writer = std::io::BufWriter::new(writer);
    py.detach(|| {
        // Move the identities in (they're only `Send`); the file-likes stay
        // borrowed so they are dropped with the GIL held.
        let identities = identities;
        let decryptor = age::Decryptor::new_buffered(ArmoredReader::new(&mut reader))
            .map_err(|e| DecryptError::new_err(e.to_string()))?;
        let mut reader = decryptor
            .decrypt(identities.iter().map(|pi| pi.as_ref().as_identity()))
            .map_err(|e| DecryptError::new_err(e.to_string()))?;
        std::io::copy(&mut reader, &mut writer)?;
        Ok(())
    })
}

#[pymodule]
fn pyrage(py: Python, m: &Bound<'_, PyModule>) -> PyResult<()> {
    // HACK(ww): pyO3 modules are not packages, so we need this nasty
    // `py_run!` hack to support `from pyrage import ...` and similar
    // import patterns.
    let x25519 = x25519::module(py)?;
    py_run!(
        py,
        x25519,
        "import sys; sys.modules['pyrage.x25519'] = x25519"
    );
    m.add_submodule(&x25519)?;

    let tag = tag::module(py)?;
    py_run!(py, tag, "import sys; sys.modules['pyrage.tag'] = tag");
    m.add_submodule(&tag)?;

    let tagpq = tagpq::module(py)?;
    py_run!(py, tagpq, "import sys; sys.modules['pyrage.tagpq'] = tagpq");
    m.add_submodule(&tagpq)?;

    let ssh = ssh::module(py)?;
    py_run!(py, ssh, "import sys; sys.modules['pyrage.ssh'] = ssh");
    m.add_submodule(&ssh)?;

    let pq = pq::module(py)?;
    py_run!(py, pq, "import sys; sys.modules['pyrage.pq'] = pq");
    m.add_submodule(&pq)?;

    let passphrase = passphrase::module(py)?;
    py_run!(
        py,
        passphrase,
        "import sys; sys.modules['pyrage.passphrase'] = passphrase"
    );
    m.add_submodule(&passphrase)?;

    let plugin = plugin::module(py)?;
    py_run!(
        py,
        plugin,
        "import sys; sys.modules['pyrage.plugin'] = plugin"
    );
    m.add_submodule(&plugin)?;

    m.add("IdentityError", py.get_type::<IdentityError>())?;
    m.add("RecipientError", py.get_type::<RecipientError>())?;

    m.add("EncryptError", py.get_type::<EncryptError>())?;
    m.add_wrapped(wrap_pyfunction!(encrypt))?;
    m.add_wrapped(wrap_pyfunction!(encrypt_file))?;
    m.add_wrapped(wrap_pyfunction!(encrypt_io))?;
    m.add("DecryptError", py.get_type::<DecryptError>())?;
    m.add_wrapped(wrap_pyfunction!(decrypt))?;
    m.add_wrapped(wrap_pyfunction!(decrypt_file))?;
    m.add_wrapped(wrap_pyfunction!(decrypt_io))?;

    Ok(())
}
