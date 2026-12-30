import express from 'express';
import { OAuthError, bearerChallenge } from '../oidc/errors';
import { validateBearerToken } from '../oidc/bearer';
import { getUserClaims } from '../oidc/users';
import { parseScope, noStore } from '../oidc/params';
import { getOidcSettings } from '../oidc/settings';

/**
 * The UserInfo endpoint (OpenID Connect Core 5.3). Accepts GET and POST.
 * @returns {import('express').Router}
 */
function userinfoRouter() {
    const router = express.Router();

    router.all('/', async (req, res, next) => {
        try {
            if (req.method !== 'GET' && req.method !== 'POST') {
                res.set('Allow', 'GET, POST');
                return res.status(405).end();
            }
            noStore(res);
            const { token, user } = await validateBearerToken(req, { required: true });
            const scopes = parseScope(token.scope);
            // client_credentials tokens have no end-user and are never issued for the openid scope
            if (user == null || scopes.indexOf('openid') < 0) {
                const err = new OAuthError('insufficient_scope', 'The access token was not issued for the openid scope.', 403);
                err.headers['WWW-Authenticate'] = bearerChallenge(getOidcSettings(req.context.getApplication()).issuer, err);
                throw err;
            }
            return res.json(getUserClaims(user, scopes));
        } catch (err) {
            return next(err);
        }
    });

    return router;
}

export {
    userinfoRouter
};
