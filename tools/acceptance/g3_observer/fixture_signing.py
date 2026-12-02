"""Signing for throwaway observer fixtures. Windows uses OpenSSL without starting its CLI."""

import ctypes as c
import os
from contextlib import ExitStack

from observer_files import need
from observer_sign import (
    SigningKey, _open_windows_private_key, _windows_crypto, publish_enrollment, publish_public_key,
)


def _windows_public_key(pem):
    bind = _windows_crypto()
    ptr = c.c_void_p
    is_a = bind("EVP_PKEY_is_a", c.c_int, ptr, c.c_char_p)
    get_public = bind("EVP_PKEY_get_raw_public_key", c.c_int, ptr, ptr, c.POINTER(c.c_size_t))
    with _open_windows_private_key(bind, pem) as key:
        need(is_a(key, b"ED25519") == 1, "fixture key is not Ed25519")
        raw = c.create_string_buffer(32)
        size = c.c_size_t(len(raw))
        need(get_public(key, raw, c.byref(size)) == 1 and size.value == len(raw),
             "OpenSSL could not derive the raw Ed25519 fixture key")
        return raw.raw


class WindowsFixtureSigningKey(SigningKey):
    def __post_init__(self):
        need(_windows_public_key(self.pem) == self.signer, "private key does not match the enrolled signer")

    def verify(self, msg, signature):
        bind = _windows_crypto()
        ptr = c.c_void_p
        new_key = bind("EVP_PKEY_new_raw_public_key_ex", ptr, ptr, c.c_char_p, c.c_char_p, c.c_char_p, c.c_size_t)
        free_key = bind("EVP_PKEY_free", None, ptr)
        new_context = bind("EVP_MD_CTX_new", ptr)
        free_context = bind("EVP_MD_CTX_free", None, ptr)
        verify_init = bind("EVP_DigestVerifyInit", c.c_int, ptr, ptr, ptr, ptr, ptr)
        verify = bind("EVP_DigestVerify", c.c_int, ptr, c.c_char_p, c.c_size_t, c.c_char_p, c.c_size_t)
        with ExitStack() as cleanup:
            key = new_key(None, b"ED25519", None, self.signer, len(self.signer))
            need(key, "OpenSSL could not import the fixture public key")
            cleanup.callback(free_key, key)
            context = new_context()
            need(context, "OpenSSL could not allocate fixture verification context")
            cleanup.callback(free_context, context)
            need(verify_init(context, None, None, None, key) == 1, "OpenSSL could not initialize Ed25519 verification")
            return verify(context, signature, len(signature), msg, len(msg)) == 1


def fixture_signing_key(pem, signer):
    key_type = WindowsFixtureSigningKey if os.name == "nt" else SigningKey
    return key_type(pem, signer)


def publish_fixture_public_key(pem, output):
    if os.name == "nt":
        return publish_enrollment(_windows_public_key(pem), output)
    return publish_public_key(pem, output)
