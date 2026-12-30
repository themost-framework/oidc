import { DataError } from '@themost/common';
import { hashSecret, isHashedSecret } from '../crypto';

const AUTH_METHODS = [ 'client_secret_basic', 'client_secret_post', 'none' ];
const GRANT_TYPES = [ 'authorization_code', 'refresh_token', 'client_credentials' ];
const RESPONSE_TYPES = [ 'code' ];

/**
 * @param {string} message
 * @param {string} field
 * @returns {DataError}
 */
function invalid(message, field) {
    return new DataError('E_CLIENT_METADATA', message, null, 'OAuthClient', field);
}

/**
 * Validates a redirect URI according to RFC 6749 3.1.2 (absolute URI, no fragment)
 * @param {string} uri
 * @returns {boolean}
 */
function isValidRedirectUri(uri) {
    if (typeof uri !== 'string' || uri.indexOf('#') >= 0) {
        return false;
    }
    try {
        new URL(uri);
        return true;
    } catch (err) {
        return false;
    }
}

/**
 * Validates client metadata and hashes the client secret before an OAuthClient is stored.
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function beforeSave(event, callback) {
    (async function () {
        const target = event.target;
        const previous = event.state === 2 ? (event.previous || {}) : {};
        const value = (name) => Object.prototype.hasOwnProperty.call(target, name) ? target[name] : previous[name];

        if (event.state === 1) {
            target.grantTypes = target.grantTypes || [ 'authorization_code' ];
            // clients which do not use the authorization endpoint have no response types
            const usesAuthorizationEndpoint = Array.isArray(target.grantTypes) && target.grantTypes.indexOf('authorization_code') >= 0;
            target.responseTypes = target.responseTypes || (usesAuthorizationEndpoint ? [ 'code' ] : []);
        }
        const grantTypes = value('grantTypes') || [];
        if (!Array.isArray(grantTypes) || grantTypes.some((x) => GRANT_TYPES.indexOf(x) < 0)) {
            throw invalid(`Grant types must be a subset of ${GRANT_TYPES.join(', ')}.`, 'grantTypes');
        }
        // clients which do not use the authorization endpoint may have no redirect URIs
        const redirectUris = value('redirectUris') || [];
        if (!Array.isArray(redirectUris)) {
            throw invalid('Redirect URIs must be an array.', 'redirectUris');
        }
        if (grantTypes.indexOf('authorization_code') >= 0 && redirectUris.length === 0) {
            throw invalid('At least one redirect URI is required.', 'redirectUris');
        }
        const invalidUri = redirectUris.find((uri) => !isValidRedirectUri(uri));
        if (invalidUri !== undefined) {
            throw invalid(`Invalid redirect URI "${invalidUri}". Redirect URIs must be absolute and must not include a fragment.`, 'redirectUris');
        }
        const responseTypes = value('responseTypes') || [];
        if (!Array.isArray(responseTypes) || responseTypes.some((x) => RESPONSE_TYPES.indexOf(x) < 0)) {
            throw invalid(`Response types must be a subset of ${RESPONSE_TYPES.join(', ')}.`, 'responseTypes');
        }
        const authMethod = value('tokenEndpointAuthMethod') || 'client_secret_basic';
        if (AUTH_METHODS.indexOf(authMethod) < 0) {
            throw invalid(`Token endpoint authentication method must be one of ${AUTH_METHODS.join(', ')}.`, 'tokenEndpointAuthMethod');
        }
        // RFC 6749 4.4: the client credentials grant must only be used by confidential clients
        if (authMethod === 'none' && grantTypes.indexOf('client_credentials') >= 0) {
            throw invalid('A public client (token_endpoint_auth_method=none) cannot use the client_credentials grant.', 'grantTypes');
        }
        const clientSecret = value('clientSecret');
        if (authMethod === 'none') {
            // a public client cannot keep a secret
            if (clientSecret != null && clientSecret !== '') {
                throw invalid('A public client (token_endpoint_auth_method=none) must not have a client secret.', 'clientSecret');
            }
        } else if (clientSecret == null || clientSecret === '') {
            throw invalid('A confidential client requires a client secret.', 'clientSecret');
        }
        if (Object.prototype.hasOwnProperty.call(target, 'clientSecret') && target.clientSecret && !isHashedSecret(target.clientSecret)) {
            target.clientSecret = await hashSecret(target.clientSecret);
        }
    })().then(() => {
        return callback();
    }).catch((err) => {
        return callback(err);
    });
}

/**
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function afterSave(event, callback) {
    return callback();
}

export {
    beforeSave,
    afterSave
}
