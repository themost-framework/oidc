import path from 'path';

const DEFAULT_SETTINGS = {
    issuer: 'http://localhost:3000/auth',
    keys: {
        path: 'keys/signing-key.json',
        alg: 'RS256',
        modulusLength: 2048
    },
    authorizationCodeLifetime: 60,
    accessTokenLifetime: 3600,
    idTokenLifetime: 3600,
    refreshTokenLifetime: 2592000,
    sessionLifetime: 28800
};

/**
 * @typedef {Object} OidcSettings
 * @property {string} issuer - the issuer identifier (https URL without query or fragment)
 * @property {{path: string, alg: string, modulusLength: number}} keys - signing key options
 * @property {number} authorizationCodeLifetime - seconds
 * @property {number} accessTokenLifetime - seconds
 * @property {number} idTokenLifetime - seconds
 * @property {number} refreshTokenLifetime - seconds
 * @property {number} sessionLifetime - seconds of the end-user session at the provider
 */

/**
 * Returns the OpenID provider settings (settings/oidc in app.json).
 * OIDC_ISSUER and OIDC_KEY_PATH environment variables override the configured values.
 * @param {import('@themost/common').ApplicationBase} app
 * @returns {OidcSettings}
 */
function getOidcSettings(app) {
    const configured = app.getConfiguration().getSourceAt('settings/oidc') || {};
    const settings = Object.assign({}, DEFAULT_SETTINGS, configured);
    settings.keys = Object.assign({}, DEFAULT_SETTINGS.keys, configured.keys);
    if (process.env.OIDC_ISSUER) {
        settings.issuer = process.env.OIDC_ISSUER;
    }
    if (process.env.OIDC_KEY_PATH) {
        settings.keys.path = process.env.OIDC_KEY_PATH;
    }
    // the issuer identifier must not have a trailing slash, a query or a fragment
    const issuer = new URL(settings.issuer);
    if (issuer.search || issuer.hash) {
        throw new Error('Invalid OpenID provider configuration. The issuer must not contain a query or a fragment.');
    }
    settings.issuer = settings.issuer.replace(/\/+$/, '');
    settings.keys.path = path.resolve(process.cwd(), settings.keys.path);
    return settings;
}

/**
 * Returns the base path of the issuer URL (e.g. "/" for https://example.com, "/oidc" for https://example.com/oidc)
 * where the provider endpoints are mounted
 * @param {OidcSettings} settings
 * @returns {string}
 */
function getIssuerPath(settings) {
    const pathname = new URL(settings.issuer).pathname.replace(/\/+$/, '');
    return pathname.length ? pathname : '/';
}

export {
    getOidcSettings,
    getIssuerPath
};
