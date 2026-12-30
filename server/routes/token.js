import express from 'express';
import { OAuthError } from '../oidc/errors';
import { readBodyParams, parseScope, noStore } from '../oidc/params';
import { authenticateClient } from '../oidc/clients';
import { findUser } from '../oidc/users';
import { hashToken, s256, safeEqual } from '../oidc/crypto';
import { TokenService } from '../services/TokenService';

const PKCE_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const TOKEN_PARAMS = [
    'grant_type', 'code', 'redirect_uri', 'code_verifier', 'refresh_token', 'scope', 'client_id', 'client_secret'
];

/**
 * @param {string} description
 * @returns {OAuthError}
 */
function invalidGrant(description) {
    return new OAuthError('invalid_grant', description);
}

/**
 * Exchanges an authorization code (RFC 6749 4.1.3, RFC 7636 4.6, OpenID Connect Core 3.1.3.2)
 * @param {import('@themost/data').DataContext} context
 * @param {*} client
 * @param {Object<string,string>} params
 */
async function authorizationCodeGrant(context, client, params) {
    if (params.code == null) {
        throw new OAuthError('invalid_request', 'The code parameter is required.');
    }
    if (params.redirect_uri == null) {
        throw new OAuthError('invalid_request', 'The redirect_uri parameter is required.');
    }
    const tokenService = context.getApplication().getService(TokenService);
    // silent: authorization codes are hidden, server-managed records
    const authorizationCode = await context.model('OAuthAuthorizationCode')
        .where('code').equal(hashToken(params.code))
        .silent()
        .getTypedItem();
    if (authorizationCode == null || authorizationCode.client !== client.id) {
        throw invalidGrant('The authorization code is invalid.');
    }
    if (authorizationCode.used) {
        // RFC 6749 4.1.2: a code used more than once revokes every token issued for it
        await tokenService.revokeGrant(context, authorizationCode.grantId);
        throw invalidGrant('The authorization code has already been used.');
    }
    // codes are single-use: mark the code as used before anything else
    await context.model('OAuthAuthorizationCode').silent().save({ id: authorizationCode.id, used: true });
    if (authorizationCode.isExpired()) {
        throw invalidGrant('The authorization code has expired.');
    }
    if (authorizationCode.redirectUri !== params.redirect_uri) {
        throw invalidGrant('The redirect_uri does not match the one of the authorization request.');
    }
    if (authorizationCode.codeChallenge) {
        if (params.code_verifier == null || !PKCE_PATTERN.test(params.code_verifier)) {
            throw invalidGrant('A valid code_verifier is required.');
        }
        if (!safeEqual(s256(params.code_verifier), authorizationCode.codeChallenge)) {
            throw invalidGrant('The code_verifier does not match the code_challenge.');
        }
    } else if (params.code_verifier != null) {
        // the authorization request did not use PKCE (prevents PKCE downgrade)
        throw invalidGrant('The code_verifier was not expected.');
    }
    const user = await findUser(context, authorizationCode.user);
    if (user == null) {
        throw invalidGrant('The end-user is no longer active.');
    }
    return tokenService.issueTokens(context, {
        client,
        user,
        scope: authorizationCode.scope,
        grantId: authorizationCode.grantId,
        authTime: authorizationCode.authTime,
        nonce: authorizationCode.nonce
    });
}

/**
 * Refreshes an access token (RFC 6749 6, OpenID Connect Core 12). Refresh tokens are rotated;
 * using a rotated (revoked) refresh token again revokes the whole grant.
 * @param {import('@themost/data').DataContext} context
 * @param {*} client
 * @param {Object<string,string>} params
 */
async function refreshTokenGrant(context, client, params) {
    if (params.refresh_token == null) {
        throw new OAuthError('invalid_request', 'The refresh_token parameter is required.');
    }
    const tokenService = context.getApplication().getService(TokenService);
    const refreshToken = await tokenService.findRefreshToken(context, params.refresh_token);
    if (refreshToken == null || refreshToken.client !== client.id) {
        throw invalidGrant('The refresh token is invalid.');
    }
    if (refreshToken.revoked) {
        await tokenService.revokeGrant(context, refreshToken.grantId);
        throw invalidGrant('The refresh token has been revoked.');
    }
    if (!refreshToken.isActive()) {
        throw invalidGrant('The refresh token has expired.');
    }
    const originalScope = parseScope(refreshToken.scope);
    let scopes = originalScope;
    if (params.scope != null) {
        scopes = parseScope(params.scope);
        if (scopes.length === 0 || scopes.some((x) => originalScope.indexOf(x) < 0)) {
            throw new OAuthError('invalid_scope', 'The requested scope exceeds the scope granted by the end-user.');
        }
    }
    const user = await findUser(context, refreshToken.user);
    if (user == null) {
        throw invalidGrant('The end-user is no longer active.');
    }
    await tokenService.revokeToken(context, 'OAuthRefreshToken', refreshToken.id);
    return tokenService.issueTokens(context, {
        client,
        user,
        scope: scopes.join(' '),
        refreshScope: refreshToken.scope,
        refreshExpiresAt: refreshToken.expiresAt,
        grantId: refreshToken.grantId,
        authTime: refreshToken.authTime
    });
}

/**
 * Scope values which request claims of an end-user, so they cannot be granted to a client acting on its own behalf
 */
const END_USER_SCOPES = [ 'openid', 'profile', 'email', 'address', 'phone', 'offline_access' ];

/**
 * Issues an access token to a confidential client acting on its own behalf (RFC 6749 4.4).
 * The scope defaults to the default scopes of the client; a requested scope must be one of its default
 * or optional scopes. End-user scopes are never granted.
 * @param {import('@themost/data').DataContext} context
 * @param {*} client
 * @param {Object<string,string>} params
 */
async function clientCredentialsGrant(context, client, params) {
    // RFC 6749 4.4: the client credentials grant type must only be used by confidential clients
    if (client.isPublic()) {
        throw new OAuthError('unauthorized_client', 'A public client cannot use the client_credentials grant.');
    }
    const withoutEndUserScopes = (items) => items.map((x) => x.name).filter((x) => END_USER_SCOPES.indexOf(x) < 0);
    const allowed = withoutEndUserScopes(await client.getAllowedScopes());
    let scopes = withoutEndUserScopes(await client.getDefaultScopes());
    if (params.scope != null) {
        scopes = parseScope(params.scope);
        const notAllowed = scopes.filter((x) => allowed.indexOf(x) < 0);
        if (notAllowed.length > 0) {
            throw new OAuthError('invalid_scope', `The client is not allowed to request ${notAllowed.join(' ')}.`);
        }
    }
    if (scopes.length === 0) {
        throw new OAuthError('invalid_scope', 'The client has no default scope, so the scope parameter is required.');
    }
    const tokenService = context.getApplication().getService(TokenService);
    return tokenService.issueClientToken(context, {
        client,
        scope: scopes.join(' ')
    });
}

/**
 * The token endpoint (RFC 6749 3.2, OpenID Connect Core 3.1.3)
 * @returns {import('express').Router}
 */
function tokenRouter() {
    const router = express.Router();

    router.post('/', async (req, res, next) => {
        try {
            noStore(res);
            const params = readBodyParams(req, TOKEN_PARAMS);
            const client = await authenticateClient(req.context, req);
            if (params.grant_type == null) {
                throw new OAuthError('invalid_request', 'The grant_type parameter is required.');
            }
            let response;
            if (params.grant_type === 'authorization_code') {
                if (!client.allowsGrantType('authorization_code')) {
                    throw new OAuthError('unauthorized_client', 'The client is not allowed to use this grant type.');
                }
                response = await authorizationCodeGrant(req.context, client, params);
            } else if (params.grant_type === 'refresh_token') {
                if (!client.allowsGrantType('refresh_token')) {
                    throw new OAuthError('unauthorized_client', 'The client is not allowed to use this grant type.');
                }
                response = await refreshTokenGrant(req.context, client, params);
            } else if (params.grant_type === 'client_credentials') {
                if (!client.allowsGrantType('client_credentials')) {
                    throw new OAuthError('unauthorized_client', 'The client is not allowed to use this grant type.');
                }
                response = await clientCredentialsGrant(req.context, client, params);
            } else {
                throw new OAuthError('unsupported_grant_type', 'The grant type is not supported.');
            }
            return res.json(response);
        } catch (err) {
            return next(err);
        }
    });

    return router;
}

export {
    tokenRouter
};
