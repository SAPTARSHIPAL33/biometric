"""
setup_credentials.py — Sub-Step 4.3: Secure local Windows credential storage.

Prompts for your Windows domain, username, and password, encrypts them as
UTF-8 JSON using Windows DPAPI (CryptProtectData with CRYPTPROTECT_LOCAL_MACHINE),
and writes the encrypted binary blob to C:\\ProgramData\\BiometricUnlock\\creds.dat.

Because CRYPTPROTECT_LOCAL_MACHINE is used, a SYSTEM-level Windows Credential
Provider DLL running inside LogonUI.exe on this same machine can decrypt the
blob with CryptUnprotectData without needing the user's interactive session key.

Usage:
    python setup_credentials.py              # Interactive setup + immediate verify
    python setup_credentials.py --verify     # Verify existing creds.dat decrypts cleanly
    python setup_credentials.py --self-test  # Round-trip DPAPI test on a temp file
"""

import argparse
import ctypes
from ctypes import wintypes
import getpass
import json
import os
from pathlib import Path
import sys
import tempfile

DEFAULT_CREDS_PATH = Path(r"C:\ProgramData\BiometricUnlock\creds.dat")

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4
DPAPI_DESCRIPTION = "BiometricUnlockCredentials"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


if sys.platform != "win32":
    raise RuntimeError("setup_credentials.py requires Windows (DPAPI / crypt32.dll).")

_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32

_crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),  # pDataIn
    wintypes.LPCWSTR,           # szDataDescr
    ctypes.POINTER(DATA_BLOB),  # pOptionalEntropy
    ctypes.c_void_p,            # pvReserved
    ctypes.c_void_p,            # pPromptStruct
    wintypes.DWORD,             # dwFlags
    ctypes.POINTER(DATA_BLOB),  # pDataOut
]
_crypt32.CryptProtectData.restype = wintypes.BOOL

_crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),       # pDataIn
    ctypes.POINTER(wintypes.LPWSTR), # ppszDataDescr
    ctypes.POINTER(DATA_BLOB),       # pOptionalEntropy
    ctypes.c_void_p,                 # pvReserved
    ctypes.c_void_p,                 # pPromptStruct
    wintypes.DWORD,                  # dwFlags
    ctypes.POINTER(DATA_BLOB),       # pDataOut
]
_crypt32.CryptUnprotectData.restype = wintypes.BOOL

_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.LocalFree.restype = ctypes.c_void_p


def _bytes_to_blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    """Create a DATA_BLOB backed by a mutable ctypes byte buffer."""
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    blob = DATA_BLOB(len(data), buf)
    return blob, buf


def dpapi_protect_machine(plaintext: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI with CRYPTPROTECT_LOCAL_MACHINE."""
    in_blob, _buf = _bytes_to_blob(plaintext)
    out_blob = DATA_BLOB()

    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        DPAPI_DESCRIPTION,
        None,
        None,
        None,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Decrypt a Windows DPAPI binary blob on this machine."""
    in_blob, _buf = _bytes_to_blob(ciphertext)
    out_blob = DATA_BLOB()
    descr_ptr = wintypes.LPWSTR()

    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(descr_ptr),
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if descr_ptr:
            _kernel32.LocalFree(descr_ptr)
        _kernel32.LocalFree(out_blob.pbData)


def save_credentials(domain: str, username: str, password: str, target_path: Path) -> None:
    """Serialize credentials as UTF-8 JSON, DPAPI-protect them, and write to disk."""
    payload = json.dumps(
        {
            "domain": domain,
            "username": username,
            "password": password,
        },
        ensure_ascii=False,
    ).encode("utf-8")

    encrypted = dpapi_protect_machine(payload)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(encrypted)


def load_and_verify_credentials(target_path: Path) -> dict:
    """Read and decrypt creds.dat, returning the parsed credential dictionary."""
    if not target_path.is_file():
        raise FileNotFoundError(f"Credential blob not found at: {target_path}")

    encrypted = target_path.read_bytes()
    decrypted = dpapi_unprotect(encrypted)
    data = json.loads(decrypted.decode("utf-8"))

    for field in ("domain", "username", "password"):
        if field not in data or not isinstance(data[field], str):
            raise ValueError(f"Decrypted blob is missing valid '{field}' field.")
    return data


def run_self_test() -> None:
    """Prove DPAPI local-machine encryption and decryption round-trip cleanly."""
    sample = {
        "domain": os.environ.get("USERDOMAIN", "."),
        "username": "dpapi_test_user",
        "password": "dpapi_test_password!@#",
    }
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir) / "test_creds.dat"
        save_credentials(sample["domain"], sample["username"], sample["password"], tmp_path)
        raw_blob = tmp_path.read_bytes()
        assert b"dpapi_test_password" not in raw_blob, "Plaintext leaked into encrypted blob!"
        recovered = load_and_verify_credentials(tmp_path)
        assert recovered == sample, "Decrypted credentials do not match!"
        print(f"[PASS] DPAPI CRYPTPROTECT_LOCAL_MACHINE round-trip verified ({len(raw_blob)} bytes).")


def run_interactive_setup(target_path: Path) -> None:
    """Prompt for Windows credentials, encrypt with DPAPI, save, and verify."""
    default_domain = os.environ.get("USERDOMAIN", ".")
    default_user = getpass.getuser()

    print("── Biometric Unlock: Windows Credential Setup ───────────────────────")
    print("Note: If you sign in with a Windows Hello PIN, enter your actual")
    print("      Windows/Microsoft account PASSWORD (not your PIN).\n")

    domain = input(f"Domain / Computer [{default_domain}]: ").strip() or default_domain
    username = input(f"Windows Username  [{default_user}]: ").strip() or default_user
    password = getpass.getpass("Windows Password  : ")

    if not password:
        print("[ERROR] Password cannot be empty.")
        sys.exit(1)

    save_credentials(domain, username, password, target_path)
    print(f"\n[OK]   Encrypted credentials saved to: {target_path}")

    recovered = load_and_verify_credentials(target_path)
    if (
        recovered["domain"] == domain
        and recovered["username"] == username
        and recovered["password"] == password
    ):
        print(
            f"[PASS] Verification succeeded for {recovered['domain']}\\{recovered['username']} "
            f"(password length: {len(recovered['password'])} chars)."
        )
    else:
        print("[ERROR] Verification mismatch after saving!")
        sys.exit(1)

    print(
        "\n[TIP]  Run an elevated PowerShell check to restrict ACLs to SYSTEM + Administrators:\n"
        f'       icacls "{target_path.parent}" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"'
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage DPAPI-encrypted Windows unlock credentials.")
    parser.add_argument(
        "--path",
        type=Path,
        default=DEFAULT_CREDS_PATH,
        help=f"Output path for encrypted blob (default: {DEFAULT_CREDS_PATH})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify that an existing creds.dat decrypts properly on this machine.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run a temporary DPAPI encrypt/decrypt round-trip test without touching creds.dat.",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.verify:
        data = load_and_verify_credentials(args.path)
        print(
            f"[PASS] Successfully decrypted {args.path} "
            f"for {data['domain']}\\{data['username']} (password: {len(data['password'])} chars)."
        )
        return

    run_interactive_setup(args.path)


if __name__ == "__main__":
    main()
