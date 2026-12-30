import express from 'express';
import { OAuthError } from '../oidc/errors';
import { readBodyParams, noStore } from '../oidc/params';
import { authenticateClient } from '../oidc/clients';
import { findUser } from '../oidc/users';
import { getOidcSettings } from '../oidc/settings';
import { TokenService } from '../services/TokenService';

const PARAMS = [ 'token', 'token_type_hint', 'client_id', 'client_secret' ];

/**
 * Finds an access or a refresh token. The token_type_hint only decides the lookup order (RFC 7009 2.1).
 * @param {import('@themost/data').DataContext} context
 * @param {string} token
 * @param {string=} hint
 * @returns {Promise<{modelName: string, item: *}|null>}
 */
async function findToken(context, token, hint) {
    const tokenService = context.getApplication().getService(TokenService);
    const lookups = [
        { modelName: 'OAuthAccessToken', find: () => tokenService.findAccessToken(context, token) },
        { modelName: 'OAuthRefreshToken', find: () => tokenService.findRefreshToken(context, token) }
    ];
    if (hint === 'refresh_token') {
        lookups.reverse();
    }
    for (const lookup of lookups) {
        const item = await lookup.find();
        if (item != null) {
            return { modelName: lookup.modelName, item };
        }
    }
    return null;
}

/**
 * Token revocation (RFC 7009) and token introspection (RFC 7662) endpoints
 * @returns {{revoke: import('express').Router, introspect: import('express').Router}}
 */
function revocationRouters() {
    const revoke = express.Router();
    revoke.post('/', async (req, res, next) => {
        try {
            noStore(res);
            const params = readBodyParams(req, PARAMS);
            const client = await authenticateClient(req.context, req);
            if (params.token == null) {
                throw new OAuthError('invalid_request', 'The token parameter is required.');
            }
            const found = await findToken(req.context, params.token, params.token_type_hint);
            // RFC 7009 2.2: an invalid or unknown token is not an error
            if (found != null) {
                if (found.item.client !== client.id) {
                    throw new OAuthError('invalid_request', 'The token was not issued to this client.');
                }
                const tokenService = req.context.getApplication().getService(TokenService);
                if (found.modelName === 'OAuthRefreshToken') {
                    // revoking a refresh token invalidates the access tokens of the same grant
                    await tokenService.revokeGrant(req.context, found.item.grantId);
                } else {
                    await tokenService.revokeToken(req.context, 'OAuthAccessToken', found.item.id);
                }
            }
            return res.status(200).end();
        } catch (err) {
            return next(err);
        }
    });

    const introspect = express.Router();
    introspect.post('/', async (req, res, next) => {
        try {
            noStore(res);
            const params = readBodyParams(req, PARAMS);
            // only confidential clients (e.g. resource servers) may introspect tokens
            await authenticateClient(req.context, req, { allowPublic: false });
            if (params.token == null) {
                throw new OAuthError('invalid_request', 'The token parameter is required.');
            }
            const found = await findToken(req.context, params.token, params.token_type_hint);
            if (found == null || !found.item.isActive()) {
                return res.json({ active: false });
            }
            // tokens of the client_credentials grant have no end-user
            const user = found.item.user == null ? null : await findUser(req.context, found.item.user);
            if (found.item.user != null && user == null) {
                return res.json({ active: false });
            }
            // silent: introspection is performed by the authorization server for an authenticated client
            const tokenClient = await req.context.model('OAuthClient').where('id').equal(found.item.client)
                .select('clientId').silent().getItem();
            const result = {
                active: true,
                scope: found.item.scope,
                client_id: tokenClient && tokenClient.clientId,
                exp: Math.floor(new Date(found.item.expiresAt).getTime() / 1000),
                iat: Math.floor(new Date(found.item.dateCreated).getTime() / 1000),
                aud: tokenClient && tokenClient.clientId,
                iss: getOidcSettings(req.context.getApplication()).issuer
            };
            if (user) {
                result.username = user.name;
                result.sub = user.subject;
            }
            if (found.modelName === 'OAuthAccessToken') {
                result.token_type = 'Bearer';
            }
            return res.json(result);
        } catch (err) {
            return next(err);
        }
    });

    return { revoke, introspect };
}

export {
    revocationRouters
};
