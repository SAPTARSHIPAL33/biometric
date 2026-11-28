/**
 * publicKey.js — Stores the laptop's RSA-2048 public key (PEM format).
 *
 * This is the PUBLIC key — it is not a secret and is safe to ship with the app.
 * The corresponding PRIVATE key never leaves the laptop.
 *
 * To update: copy the full contents of desktop_client/public_key.pem here.
 */
const PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1Ajkq6wNI7xg8l3TvlzF
L8+A9PYqgRPIVrtzjUcGsoZuJSVA74HkKdZ3MdFYcl8VAECkVqFI94QwLVR0czIQ
7N35csM24pLHOTIEzIRI3GX0BlVCrdvuOa/H9X6tbZ89kXxlbhWyTVYVUhM82eMd
woLLuhgGxYGfOxrNcUboKIU7MuBv21Zh9NpMv0nW3w4VspYcBkgkhg/smEFQwhM/
1t6dVsfrgzudmYU4n22cyB5JhbAL34aOqFWRXzqZIphqOMagsCNRzfIcl2LYuEUS
ax1Dowo1gkKBv8PR1yp369sP7kAZSN3uZim4y+BCmLZsG6k3IdBOEj+6ycqFppDK
5QIDAQAB
-----END PUBLIC KEY-----`;

export default PUBLIC_KEY_PEM;
