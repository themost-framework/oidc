import { OAuthError, bearerChallenge } from './errors';
import { getOidcSettings } from './settings';
import { findUser } from './users';
import { parseScope } from './params';
import { TokenService } from '../services/TokenService';

/**
 * Extracts a bearer token from the Authorization header or, for form-encoded POST requests,
 * from the access_token body parameter (RFC 6750 2.1, 2.2). The URI query parameter method is not supported.
 * @param {import('express').Request} req
 * @returns {string|null}
 */
function getBearerToken(req) {
    const authorization = req.get('Authorization');
    let token = null;
    if (authorization) {
        const match = /^Bearer\s+([A-Za-z0-9\-._~+/]+=*)\s*$/i.exec(authorization);
        if (match == null) {
            throw new OAuthError('invalid_request', 'Invalid Authorization header.');
        }
        token = match[1];
    }
    const bodyToken = req.method === 'POST' && req.is('application/x-www-form-urlencoded') && req.body ? req.body.access_token : undefined;
    if (bodyToken != null) {
        // RFC 6750 2: a client must not use more than one method to transmit the token
        if (token != null || typeof bodyToken !== 'string') {
            throw new OAuthError('invalid_request', 'The access token must be sent with exactly one method.');
        }
        token = bodyToken;
    }
    return token;
}

/**
 * Validates the bearer token of a request and returns the token with its user
 * (user is null for a token issued with the client_credentials grant)
 * @param {import('express').Request} req
 * @param {{required: boolean}} options
 * @returns {Promise<{token: *, user: *}|null>}
 */
async function validateBearerToken(req, options) {
    const realm = getOidcSettings(req.context.getApplication()).issuer;
    const challenge = (err) => {
        err.headers['WWW-Authenticate'] = bearerChallenge(realm, err.error === 'unauthorized' ? null : err);
        return err;
    };
    let token;
    try {
        token = getBearerToken(req);
    } catch (err) {
        throw challenge(err);
    }
    if (token == null) {
        if (options.required) {
            // RFC 6750 3.1: no error code when the request lacks any authentication information
            throw challenge(new OAuthError('unauthorized', 'An access token is required.', 401));
        }
        return null;
    }
    const tokenService = req.context.getApplication().getService(TokenService);
    const accessToken = await tokenService.findAccessToken(req.context, token);
    const invalidToken = () => challenge(new OAuthError('invalid_token', 'The access token is invalid, expired or revoked.', 401));
    if (accessToken == null || !accessToken.isActive()) {
        throw invalidToken();
    }
    if (accessToken.user == null) {
        // a token issued to a client on its own behalf (client_credentials grant)
        return { token: accessToken, user: null };
    }
    const user = await findUser(req.context, accessToken.user);
    if (user == null) {
        throw invalidToken();
    }
    return { token: accessToken, user };
}

/**
 * Express middleware which authenticates requests carrying an access token issued by this provider
 * and sets the interactive user of the @themost/data context (req.context.user), so that model
 * privileges apply to the end-user. Requests without a token continue as anonymous.
 * @returns {import('express').RequestHandler}
 */
function bearerAuthentication() {
    return async (req, res, next) => {
        try {
            const result = await validateBearerToken(req, { required: false });
            // client_credentials tokens do not identify an end-user, so those requests continue as anonymous
            if (result && result.user) {
                req.context.user = {
                    name: result.user.name,
                    authenticationType: 'Bearer',
                    authenticationScope: parseScope(result.token.scope).join(' ')
                };
            }
            return next();
        } catch (err) {
            if (err instanceof OAuthError) {
                res.set(err.headers);
                return res.status(err.status).json(err);
            }
            return next(err);
        }
    };
}

export {
    validateBearerToken,
    bearerAuthentication
};
