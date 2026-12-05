use std::str::FromStr;

use age::secrecy::ExposeSecret;
use pyo3::exceptions::PyFutureWarning;
use pyo3::{prelude::*, types::PyType};

use crate::{IdentityError, RecipientError};

#[allow(deprecated)]
#[pyclass(from_py_object, module = "pyrage.x25519")]
#[derive(Clone)]
pub(crate) struct Recipient(pub(crate) age::x25519::Recipient);

#[allow(deprecated)]
#[pymethods]
impl Recipient {
    #[pyo3(warn(message = "Classic X25519 recipients are not safe against future cryptographically-relevant quantum computers. Use pyrage.pq.Recipient for new recipients; keep existing recipients for compatibility.", category=PyFutureWarning))]
    #[classmethod]
    fn from_str(_cls: &Bound<'_, PyType>, v: &str) -> PyResult<Self> {
        age::x25519::Recipient::from_str(v)
            .map(Self)
            .map_err(RecipientError::new_err)
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }
}

#[pyclass(from_py_object, module = "pyrage.x25519")]
#[derive(Clone)]
pub(crate) struct Identity(pub(crate) age::x25519::Identity);

#[allow(deprecated)]
#[pymethods]
impl Identity {
    #[pyo3(warn(message = "This identity is not safe against future cryptographically-relevant quantum computers. Use pyrage.pq.Identity.generate() instead.", category=PyFutureWarning))]
    #[classmethod]
    fn generate(_cls: &Bound<'_, PyType>) -> Self {
        Self(age::x25519::Identity::generate())
    }

    #[classmethod]
    fn from_str(_cls: &Bound<'_, PyType>, v: &str) -> PyResult<Self> {
        let identity = age::x25519::Identity::from_str(v)
            .map_err(|e| IdentityError::new_err(e.to_string()))?;

        Ok(Self(identity))
    }

    fn to_public(&self) -> Recipient {
        Recipient(self.0.to_public())
    }

    fn __str__(&self) -> String {
        self.0.to_string().expose_secret().into()
    }
}

pub(crate) fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    let module = PyModule::new(py, "x25519")?;

    module.add_class::<Recipient>()?;
    module.add_class::<Identity>()?;

    Ok(module)
}
