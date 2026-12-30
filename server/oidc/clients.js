import { OAuthError } from './errors';

/**
 * Finds an enabled client by its client_id.
 * Client lookups run in silent mode: they are performed by the authorization server itself,
 * before any end-user or client is authenticated, so model privileges cannot apply yet.
 * @param {import('@themost/data').DataContext} context
 * @param {string} clientId
 * @returns {Promise<import('./models/OAuthClient').OAuthClient|null>}
 */
async function findClient(context, clientId) {
    if (typeof clientId !== 'string' || clientId.length === 0) {
        return null;
    }
    const client = await context.model('OAuthClient')
        .where('clientId').equal(clientId)
        .silent()
        .getTypedItem();
    if (client == null || !client.enabled) {
        return null;
    }
    return client;
}

/**
 * Decodes a value of the client_secret_basic Authorization header.
 * RFC 6749 2.3.1: client_id and client_secret are encoded with application/x-www-form-urlencoded before base64.
 * @param {string} value
 * @returns {string}
 */
function formDecode(value) {
    return decodeURIComponent(value.replace(/\+/g, ' '));
}

/**
 * @param {string} description
 * @returns {OAuthError}
 */
function invalidClient(description) {
    const err = new OAuthError('invalid_client', description || 'Client authentication failed.', 401);
    err.headers['WWW-Authenticate'] = 'Basic realm="@themost/oidc"';
    return err;
}

/**
 * Authenticates the client of a token, revocation or introspection request
 * using client_secret_basic, client_secret_post or none (public clients, client_id only).
 * The method used must be the one registered for the client.
 * @param {import('@themost/data').DataContext} context
 * @param {import('express').Request} req
 * @param {{allowPublic: boolean}=} options
 * @returns {Promise<import('./models/OAuthClient').OAuthClient>}
 */
async function authenticateClient(context, req, options) {
    const allowPublic = options == null || options.allowPublic !== false;
    const body = req.body || {};
    let method = null;
    let clientId = null;
    let clientSecret = null;
    const authorization = req.get('Authorization');
    if (authorization) {
        const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(authorization);
        if (match == null) {
            throw invalidClient('Unsupported client authentication scheme.');
        }
        const decoded = Buffer.from(match[1], 'base64').toString('utf8');
        const separator = decoded.indexOf(':');
        if (separator < 0) {
            throw invalidClient('Invalid client credentials.');
        }
        try {
            clientId = formDecode(decoded.substring(0, separator));
            clientSecret = formDecode(decoded.substring(separator + 1));
        } catch (err) {
            throw invalidClient('Invalid client credentials.');
        }
        method = 'client_secret_basic';
        if (body.client_id != null && body.client_id !== clientId) {
            throw new OAuthError('invalid_request', 'The client_id parameter does not match the authenticated client.');
        }
    }
    if (body.client_secret != null) {
        // RFC 6749 2.3: a client must not use more than one authentication method in each request
        if (method != null) {
            throw new OAuthError('invalid_request', 'The client used more than one authentication method.');
        }
        method = 'client_secret_post';
        clientId = body.client_id;
        clientSecret = body.client_secret;
    }
    if (method == null && body.client_id != null) {
        method = 'none';
        clientId = body.client_id;
    }
    if (method == null) {
        throw invalidClient('Client authentication is required.');
    }
    if (typeof clientId !== 'string' || (method !== 'none' && typeof clientSecret !== 'string')) {
        throw new OAuthError('invalid_request', 'Invalid client credentials parameters.');
    }
    const client = await findClient(context, clientId);
    if (client == null) {
        throw invalidClient();
    }
    if (client.tokenEndpointAuthMethod !== method) {
        throw invalidClient(`The client must authenticate with ${client.tokenEndpointAuthMethod}.`);
    }
    if (method === 'none') {
        if (!allowPublic) {
            throw invalidClient('Public clients are not allowed to use this endpoint.');
        }
        return client;
    }
    const verified = await client.verifySecret(clientSecret);
    if (!verified) {
        throw invalidClient();
    }
    return client;
}

export {
    findClient,
    authenticateClient
};
