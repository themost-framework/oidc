import crypto from 'crypto';

/**
 * Prefix of a password (or client secret) hashed by this module.
 * Format: {scrypt}<N>$<r>$<p>$<salt (base64url)>$<derived key (base64url)>
 */
const SCRYPT_PREFIX = '{scrypt}';
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };
const SCRYPT_KEY_LENGTH = 32;
const CLEAR_PREFIX = '{clear}';

/**
 * @param {string} secret
 * @param {Buffer} salt
 * @param {{N: number, r: number, p: number}} params
 * @returns {Promise<Buffer>}
 */
function scrypt(secret, salt, params) {
    return new Promise((resolve, reject) => {
        crypto.scrypt(secret, salt, SCRYPT_KEY_LENGTH, Object.assign({ maxmem: 64 * 1024 * 1024 }, params), (err, key) => {
            if (err) {
                return reject(err);
            }
            return resolve(key);
        });
    });
}

/**
 * Returns true if the given value is already a hash produced by hashSecret()
 * @param {string} value
 * @returns {boolean}
 */
function isHashedSecret(value) {
    return typeof value === 'string' && value.startsWith(SCRYPT_PREFIX);
}

/**
 * Hashes a password or a client secret with scrypt and a random salt.
 * A value prefixed with {clear} is treated as plain text (the prefix is removed).
 * @param {string} secret
 * @returns {Promise<string>}
 */
async function hashSecret(secret) {
    if (typeof secret !== 'string' || secret.length === 0) {
        throw new TypeError('Expected a non-empty secret');
    }
    const plain = secret.startsWith(CLEAR_PREFIX) ? secret.substring(CLEAR_PREFIX.length) : secret;
    const salt = crypto.randomBytes(16);
    const key = await scrypt(plain, salt, SCRYPT_PARAMS);
    const { N, r, p } = SCRYPT_PARAMS;
    return `${SCRYPT_PREFIX}${N}$${r}$${p}$${salt.toString('base64url')}$${key.toString('base64url')}`;
}

/**
 * Verifies a plain secret against a hash produced by hashSecret()
 * @param {string} secret
 * @param {string} hash
 * @returns {Promise<boolean>}
 */
async function verifySecret(secret, hash) {
    if (typeof secret !== 'string' || !isHashedSecret(hash)) {
        return false;
    }
    const parts = hash.substring(SCRYPT_PREFIX.length).split('$');
    if (parts.length !== 5) {
        return false;
    }
    const [N, r, p] = parts.slice(0, 3).map((x) => parseInt(x, 10));
    const salt = Buffer.from(parts[3], 'base64url');
    const expected = Buffer.from(parts[4], 'base64url');
    const actual = await scrypt(secret, salt, { N, r, p });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/**
 * Generates an opaque, URL-safe random token
 * @param {number=} size - number of random bytes (default 32)
 * @returns {string}
 */
function randomToken(size) {
    return crypto.randomBytes(size || 32).toString('base64url');
}

/**
 * Returns the SHA-256 digest (base64url) of a token. Tokens and codes are stored hashed,
 * so a database leak does not reveal usable credentials.
 * @param {string} token
 * @returns {string}
 */
function hashToken(token) {
    return crypto.createHash('sha256').update(token, 'ascii').digest('base64url');
}

/**
 * Constant-time string comparison
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') {
        return false;
    }
    const bufferA = Buffer.from(a);
    const bufferB = Buffer.from(b);
    return bufferA.length === bufferB.length && crypto.timingSafeEqual(bufferA, bufferB);
}

/**
 * Calculates a PKCE S256 code challenge (RFC 7636 4.2)
 * @param {string} codeVerifier
 * @returns {string}
 */
function s256(codeVerifier) {
    return crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

/**
 * Calculates at_hash (OpenID Connect Core 3.1.3.6) for an RS256 signed id_token:
 * the base64url encoding of the left-most half of the SHA-256 hash of the access token
 * @param {string} accessToken
 * @returns {string}
 */
function atHash(accessToken) {
    const digest = crypto.createHash('sha256').update(accessToken, 'ascii').digest();
    return digest.subarray(0, digest.length / 2).toString('base64url');
}

export {
    hashSecret,
    verifySecret,
    isHashedSecret,
    randomToken,
    hashToken,
    safeEqual,
    s256,
    atHash
};
