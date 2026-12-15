use std::str::FromStr;

use pyo3::exceptions::PyFutureWarning;
use pyo3::{prelude::*, types::PyType};

use crate::{IdentityError, RecipientError};

#[allow(deprecated)]
#[pyclass(from_py_object, module = "pyrage.ssh")]
#[derive(Clone)]
pub(crate) struct Recipient(pub(crate) age::ssh::Recipient);

#[allow(deprecated)]
#[pymethods]
impl Recipient {
    #[pyo3(warn(message = "Use pyrage.pq.Recipient for new encryption; keep existing recipients for compatibility.", category=PyFutureWarning))]
    #[classmethod]
    fn from_str(_cls: &Bound<'_, PyType>, v: &str) -> PyResult<Self> {
        let recipient = age::ssh::Recipient::from_str(v)
            .map_err(|e| RecipientError::new_err(format!("invalid public key: {:?}", e)))?;

        Ok(Self(recipient))
    }
}

#[pyclass(from_py_object, module = "pyrage.ssh")]
#[derive(Clone)]
pub(crate) struct Identity(pub(crate) age::ssh::Identity);

#[pymethods]
impl Identity {
    #[classmethod]
    #[pyo3(signature = (buf, passphrase = None))]
    fn from_buffer(
        cls: &Bound<'_, PyType>,
        buf: &[u8],
        passphrase: Option<&str>,
    ) -> PyResult<Self> {
        let identity = age::ssh::Identity::from_buffer(buf, None)
            .map_err(|e| IdentityError::new_err(e.to_string()))?;

        match identity {
            age::ssh::Identity::Unencrypted(_) => Ok(Self(identity)),
            age::ssh::Identity::Encrypted(ek) => {
                if let Some(pass) = passphrase {
                    // The key's KDF (bcrypt-pbkdf) is deliberately slow.
                    let decrypted_key = cls
                        .py()
                        .detach(|| ek.decrypt(pass.into()))
                        .map_err(|e| IdentityError::new_err(e.to_string()))?;

                    Ok(Self(age::ssh::Identity::Unencrypted(decrypted_key)))
                } else {
                    Err(IdentityError::new_err(
                        "ssh key is encrypted but a passphrase wasn't provided",
                    ))
                }
            }
            age::ssh::Identity::Unsupported(uk) => {
                // Unsupported doesn't have a Display impl, only a hardcoded `display` function.
                Err(IdentityError::new_err(format!("unsupported key: {:?}", uk)))
            }
        }
    }
}

pub(crate) fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    let module = PyModule::new(py, "ssh")?;

    module.add_class::<Recipient>()?;
    module.add_class::<Identity>()?;

    Ok(module)
}
