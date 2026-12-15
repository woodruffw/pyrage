pyrage
======

[![CI](https://github.com/woodruffw/pyrage/actions/workflows/ci.yml/badge.svg)](https://github.com/woodruffw/pyrage/actions/workflows/ci.yml)
[![PyPI version](https://badge.fury.io/py/pyrage.svg)](https://badge.fury.io/py/pyrage)
[![PyPI Downloads](https://static.pepy.tech/badge/pyrage)](https://pepy.tech/projects/pyrage)

Python bindings for the [Rust implementation of `age`](https://github.com/str4d/rage).

## Index

* [Installation](#installation)
* [Usage](#usage)
* [Development](#development)
* [Licensing](#licensing)

## Installation

You can install `pyrage` with `pip`:

```console
$ python -m pip install pyrage
```

[PEP 561](https://peps.python.org/pep-0561/)-style type stubs are also available:

```console
$ python -m pip install pyrage-stubs
```

See the [development instructions](#development) below for manual installations.

## Usage

### Identity generation (x25519 and pq)

```python
from pyrage import pq # or x25519

ident = pq.Identity.generate()

# returns the public key
ident.to_public()

# returns the private key
str(ident)
```

### Post-quantum encryption and decryption

```python
from pyrage import encrypt, decrypt, pq

identity = pq.Identity.from_str("AGE-SECRET-KEY-PQ-")

# load some recipients
carol = pq.Recipient.from_str("age1pq1z...")
dave = pq.Recipient.from_str("age1pq1q...")

# encryption
encrypted = encrypt(b"hello", [carol, dave])

# decryption
decrypted = decrypt(encrypted, [identity])
```

### Identity-based encryption and decryption

```python
from pyrage import encrypt, decrypt, ssh, x25519

# load some identities
alice = x25519.Identity.from_str("AGE-SECRET-KEY-...")
bob = ssh.Identity.from_buffer(b"---BEGIN OPENSSH PRIVATE KEY----...")

# load some recipients
carol = x25519.Recipient.from_str("age1z...")
dave = ssh.Recipient.from_str("ssh-ed25519 ...")

# encryption
encrypted = encrypt(b"bob can't be trusted", [carol, dave, alice.to_public()])

# decryption
decrypted = decrypt(encrypted, [alice, bob])
```

### Passphrase encryption and decryption

```python
from pyrage import passphrase

encrypted = passphrase.encrypt(b"something secret", "my extremely secure password")
decrypted = passphrase.decrypt(encrypted, "my extremely secure password")
```

### Threads and asyncio

All `encrypt*`/`decrypt*` functions release the GIL while they work, so they
can run in a thread pool without blocking other Python threads:

```python
import asyncio
from pyrage import encrypt, decrypt

# in a thread, via asyncio
encrypted = await asyncio.to_thread(encrypt, b"...", [carol])
```

## Development

```console
$ uv sync --locked
$ uv run --locked python -m unittest
```

## Licensing

`pyrage` is released and distributed under the terms of the [MIT License](./LICENSE).
