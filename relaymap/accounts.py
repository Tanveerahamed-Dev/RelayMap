"""A single explicit login method per account label. No credential values in inventories."""

import io
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT = "default"
PASSWORD = "password"
KEY = "ssh_key"
METHODS = (PASSWORD, KEY)
KEY_LIMIT = 256 << 10


def check_binding(account, method, transport):
    if (
        not isinstance(account, str)
        or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,47}", account)
        or (account.casefold() == DEFAULT and account != DEFAULT)
    ):
        raise ValueError("choose a distinct, non-secret account label")
    if method not in METHODS or method == KEY and transport != "ssh":
        raise ValueError("choose password or an SSH-only key")


@dataclass(frozen=True)
class Group:
    """An operator-local name and the devices explicitly assigned to it."""

    label: str
    method: str
    indices: tuple[int, ...]


def groups(devices, retained=()):
    catalog = {}
    members = {}
    for i, d in enumerate(devices):
        check_binding(d.account, d.auth_method, d.transport)
        pair = (d.account, d.auth_method)
        if catalog.setdefault(d.account.casefold(), pair) != pair:
            raise ValueError("use one exact spelling and one login method per account")
        if i not in retained:
            members.setdefault(pair, []).append(i)
    return tuple(
        Group(name, method, tuple(items)) for (name, method), items in members.items()
    )


def uses_accounts(devices):
    return any(d.account != DEFAULT or d.auth_method != PASSWORD for d in devices)


def assignment(device):
    """Only declared labels and methods can be compared. Operators are not identified."""
    return device.get("account", DEFAULT), device.get("auth_method", PASSWORD)


def _read_identity(path, phrase):
    """Read just one explicitly supplied local OpenSSH identity. Never search agent or home."""
    import paramiko
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    from .inventory import read_file

    if not path or not isinstance(phrase, str):
        raise ValueError("missing local SSH identity")
    try:
        data = read_file(Path(path), KEY_LIMIT)
        parsed = ser.load_ssh_private_key(
            data, phrase.encode("utf-8") if phrase else None
        )
        # Choose one parser by type, without trying multiple passphrases. Use
        # Paramiko's file-object interface. No unencrypted copy goes to disk.
        if isinstance(parsed, ed25519.Ed25519PrivateKey):
            cls = paramiko.Ed25519Key
        elif isinstance(parsed, rsa.RSAPrivateKey) and parsed.key_size >= 2048:
            cls = paramiko.RSAKey
        elif isinstance(parsed, ec.EllipticCurvePrivateKey):
            cls = paramiko.ECDSAKey
        else:
            raise ValueError
        ephemeral = parsed.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()
        )
        with io.StringIO(ephemeral.decode("ascii")) as buf:
            key = cls.from_private_key(buf)
        if not key.can_sign():
            raise ValueError
        return key
    except Exception:  # noqa: BLE001 - discard decoder errors, paths and sensitive content
        failure = "cannot load that local OpenSSH identity and passphrase"
    raise ValueError(failure)


class Login:
    """A short-lived, nonserializable runtime input. The label belongs to the inventory."""

    __slots__ = ("_key", "_method", "_secret", "_user")

    def __init__(self, username, secret, *, key_file=None):
        if (
            not isinstance(username, str)
            or not username.strip()
            or username.strip() != username
            or not username.isprintable()
        ):
            raise ValueError("a username is required for each account")
        if not isinstance(secret, str):
            raise TypeError("invalid login input")
        self._user = username
        if key_file is None:
            if not secret or any(
                ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF
                for c in secret
            ):
                raise ValueError("a password is required for each password account")
            self._method = PASSWORD
            self._secret = secret
            self._key = None
        else:
            self._method = KEY
            self._key = _read_identity(key_file, secret)
            self._secret = None

    def __repr__(self):
        return "<Login redacted>"

    def __reduce__(self):
        raise TypeError("login values cannot be serialized")

    def close(self):
        self._user = self._secret = self._key = None

    def value(self, method, transport):
        if (
            not self._user
            or method != self._method
            or (transport != "ssh" and (":" in self._user or method != PASSWORD))
        ):
            raise ValueError(
                "account and transport do not match the reviewed inventory"
            )
        return self._user, self._secret, self._key


def close_logins(values):
    for login in values.values():
        if isinstance(login, Login):
            login.close()


class Bindings:
    """No implicit fallback. Credentials are tied to exactly one frozen inventory."""

    def __init__(self, devices, logins, retained=()):
        self.devices = tuple(devices)
        self._scope = getattr(devices,"document",None)
        self.retained = frozenset(retained)
        required = groups(self.devices, self.retained)
        if (
            not isinstance(logins, dict)
            or set(logins) != {g.label for g in required}
            or any(not isinstance(v, Login) for v in logins.values())
        ):
            raise ValueError("provide exactly one login per active account")
        self._logins = dict(logins)
        self._targets = frozenset(
            d for i, d in enumerate(self.devices) if i not in self.retained
        )
        for device in self._targets:
            self.resolve(device)

    def check(self, devices, retained=()):
        if (tuple(devices) != self.devices or frozenset(retained) != self.retained
                or getattr(devices,"document",None) != self._scope):
            raise ValueError("account selection differs from the reviewed inventory")
        for device in self._targets:
            self.resolve(device)

    def resolve(self, device):
        if device not in self._targets or device.account not in self._logins:
            raise ValueError("device has no approved account binding")
        return self._logins[device.account].value(device.auth_method, device.transport)

    def close(self):
        close_logins(self._logins)
        self._logins.clear()
