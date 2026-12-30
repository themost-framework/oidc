import fs from 'fs';
import path from 'path';
import {ApplicationService, TraceUtils} from '@themost/common';
import {generateKeyPair, exportJWK, importJWK, calculateJwkThumbprint} from 'jose';
import {getOidcSettings} from '../oidc/settings';

const PRIVATE_MEMBERS = [ 'd', 'p', 'q', 'dp', 'dq', 'qi' ];

/**
 * Manages the signing keys of the OpenID provider.
 *
 * Keys are kept as a private JWK Set in the file configured at settings/oidc/keys/path
 * (or OIDC_KEY_PATH). The first key of the set signs new tokens; every key of the set is
 * published at the jwks_uri, so a previous key can be kept there during key rotation.
 * If the file does not exist, an RSA key pair is generated and saved on first use.
 */
class KeyStoreService extends ApplicationService {
    /**
     * @param {import('@themost/common').ApplicationBase} app
     */
    constructor(app) {
        super(app);
        /**
         * @type {Promise<{keys: Array<*>, signingKey: {kid: string, alg: string, key: *}}>|null}
         */
        this._loading = null;
    }

    /**
     * Loads (or generates) the key set once
     * @private
     */
    _load() {
        if (this._loading == null) {
            this._loading = this._loadOrGenerate().catch((err) => {
                // allow a retry on the next call
                this._loading = null;
                throw err;
            });
        }
        return this._loading;
    }

    /**
     * @private
     */
    async _loadOrGenerate() {
        const settings = getOidcSettings(this.getApplication());
        const keyPath = settings.keys.path;
        const alg = settings.keys.alg;
        if (alg !== 'RS256') {
            throw new Error('Invalid OpenID provider configuration. Only RS256 signing keys are supported.');
        }
        let keySet;
        if (fs.existsSync(keyPath)) {
            keySet = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
            if (!Array.isArray(keySet.keys)) {
                // a single JWK
                keySet = { keys: [ keySet ] };
            }
        } else {
            TraceUtils.info(`OpenID provider: generating a new ${alg} signing key at ${keyPath}`);
            const { privateKey } = await generateKeyPair(alg, {
                modulusLength: settings.keys.modulusLength,
                extractable: true
            });
            const jwk = await exportJWK(privateKey);
            jwk.kid = await calculateJwkThumbprint(jwk, 'sha256');
            jwk.alg = alg;
            jwk.use = 'sig';
            keySet = { keys: [ jwk ] };
            fs.mkdirSync(path.dirname(keyPath), { recursive: true });
            // the private key file must be readable only by the owner
            fs.writeFileSync(keyPath, JSON.stringify(keySet, null, 2), { encoding: 'utf8', mode: 0o600 });
        }
        if (keySet.keys.length === 0) {
            throw new Error(`The key set at ${keyPath} is empty.`);
        }
        for (const jwk of keySet.keys) {
            if (jwk.kty !== 'RSA') {
                throw new Error(`The key set at ${keyPath} contains a key which is not an RSA key.`);
            }
            if (jwk.kid == null) {
                jwk.kid = await calculateJwkThumbprint(jwk, 'sha256');
            }
        }
        const signingJwk = keySet.keys[0];
        if (signingJwk.d == null) {
            throw new Error(`The first key of ${keyPath} must be a private key.`);
        }
        return {
            keys: keySet.keys,
            signingKey: {
                kid: signingJwk.kid,
                alg: signingJwk.alg || alg,
                key: await importJWK(signingJwk, signingJwk.alg || alg)
            }
        };
    }

    /**
     * Returns the key which signs new tokens
     * @returns {Promise<{kid: string, alg: string, key: *}>}
     */
    async getSigningKey() {
        const { signingKey } = await this._load();
        return signingKey;
    }

    /**
     * Returns the public JWK Set published at the jwks_uri
     * @returns {Promise<{keys: Array<*>}>}
     */
    async getPublicKeySet() {
        const { keys } = await this._load();
        return {
            keys: keys.map((jwk) => {
                const publicJwk = Object.assign({}, jwk);
                PRIVATE_MEMBERS.forEach((member) => delete publicJwk[member]);
                return Object.assign(publicJwk, {
                    use: publicJwk.use || 'sig',
                    alg: publicJwk.alg || 'RS256'
                });
            })
        };
    }
}

export {
    KeyStoreService
}
