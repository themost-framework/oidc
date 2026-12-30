import express from 'express';
import crypto from 'crypto';
import { getOidcSettings } from '../oidc/settings';
import { readParams, parseScope } from '../oidc/params';
import { findClient } from '../oidc/clients';
import { findUser, authenticateUser } from '../oidc/users';
import { getSession, setSession, getCsrfToken, verifyCsrfToken } from '../oidc/session';
import { randomToken, hashToken } from '../oidc/crypto';

/**
 * The authorization request parameters this provider understands. They are carried
 * through the login and consent forms as hidden fields.
 */
const AUTHORIZATION_PARAMS = [
    'client_id', 'redirect_uri', 'response_type', 'response_mode', 'scope', 'state', 'nonce',
    'code_challenge', 'code_challenge_method', 'prompt', 'max_age', 'login_hint',
    'display', 'ui_locales', 'id_token_hint', 'acr_values', 'claims_locales',
    'request', 'request_uri', 'registration', 'claims'
];
const PROMPT_VALUES = [ 'none', 'login', 'consent', 'select_account' ];
const PKCE_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const MAX_NONCE_LENGTH = 512;
const MAX_STATE_LENGTH = 2048;

/**
 * Raised for authorization errors which are returned to the client at its redirect URI
 * (OpenID Connect Core 3.1.2.6)
 */
class AuthorizationError extends Error {
    constructor(error, description) {
        super(description);
        this.error = error;
        this.errorDescription = description;
    }
}

/**
 * @param {import('express').Response} res
 */
function setPageHeaders(res) {
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
    // the login and consent pages must not be framed (clickjacking)
    res.set('X-Frame-Options', 'DENY');
    res.set('Content-Security-Policy', 'frame-ancestors \'none\'');
}

/**
 * Redirects the user agent back to the client (response_mode=query)
 * @param {import('express').Response} res
 * @param {string} redirectUri
 * @param {Object<string,string>} values
 */
function redirectToClient(res, redirectUri, values) {
    const url = new URL(redirectUri);
    Object.keys(values).forEach((key) => {
        if (values[key] != null) {
            url.searchParams.set(key, values[key]);
        }
    });
    res.set('Cache-Control', 'no-store');
    return res.redirect(302, url.toString());
}

/**
 * Renders an error page. Used for errors which must not be redirected to the client:
 * a missing or invalid client_id or redirect_uri (RFC 6749 4.1.2.1)
 * @param {import('express').Response} res
 * @param {string} error
 * @param {string} description
 */
function renderError(res, error, description) {
    setPageHeaders(res);
    return res.status(400).render('authorize-error', { error, description });
}

/**
 * Validates an authorization request and returns the normalized request
 * @param {Object<string,string>} params
 * @param {Array<string>} duplicates
 * @param {import('../oidc/models/OAuthClient').OAuthClient} client
 * @param {{defaultScopes: Array<{name: string}>, allowedScopes: Array<{name: string}>}} clientScopes - the enabled scopes of the client
 */
function validateRequest(params, duplicates, client, clientScopes) {
    if (duplicates.length) {
        throw new AuthorizationError('invalid_request', `The ${duplicates[0]} parameter is included more than once.`);
    }
    if (params.request) {
        throw new AuthorizationError('request_not_supported', 'The request parameter is not supported.');
    }
    if (params.request_uri) {
        throw new AuthorizationError('request_uri_not_supported', 'The request_uri parameter is not supported.');
    }
    if (params.registration) {
        throw new AuthorizationError('registration_not_supported', 'The registration parameter is not supported.');
    }
    if (params.response_type == null) {
        throw new AuthorizationError('invalid_request', 'The response_type parameter is required.');
    }
    if (params.response_type !== 'code') {
        throw new AuthorizationError('unsupported_response_type', 'Only the authorization code flow (response_type=code) is supported.');
    }
    if (!client.allowsResponseType('code') || !client.allowsGrantType('authorization_code')) {
        throw new AuthorizationError('unauthorized_client', 'The client is not allowed to use the authorization code flow.');
    }
    if (params.response_mode != null && params.response_mode !== 'query') {
        throw new AuthorizationError('invalid_request', 'Only response_mode=query is supported.');
    }
    if (params.state != null && params.state.length > MAX_STATE_LENGTH) {
        throw new AuthorizationError('invalid_request', 'The state parameter is too long.');
    }
    // RFC 6749 3.3: a request without the scope parameter gets the default scopes of the client
    const requested = params.scope == null ? clientScopes.defaultScopes.map((x) => x.name) : parseScope(params.scope);
    if (requested.indexOf('openid') < 0) {
        throw new AuthorizationError('invalid_scope', 'The openid scope value is required.');
    }
    // OpenID Connect Core 3.1.2.1: scope values which are not understood are ignored;
    // scope values the client is not allowed to request are not granted (RFC 6749 3.3)
    const allowed = clientScopes.allowedScopes.map((x) => x.name);
    const scopes = requested.filter((x) => allowed.indexOf(x) >= 0);
    if (scopes.indexOf('openid') < 0) {
        throw new AuthorizationError('invalid_scope', 'The client is not allowed to request the openid scope.');
    }
    // PKCE (RFC 7636)
    if (params.code_challenge_method != null && params.code_challenge == null) {
        throw new AuthorizationError('invalid_request', 'The code_challenge parameter is required when code_challenge_method is present.');
    }
    if (params.code_challenge != null) {
        const method = params.code_challenge_method || 'plain';
        if (method !== 'S256') {
            throw new AuthorizationError('invalid_request', 'Only the S256 code challenge method is supported.');
        }
        if (!PKCE_PATTERN.test(params.code_challenge)) {
            throw new AuthorizationError('invalid_request', 'Invalid code_challenge.');
        }
    } else if (client.isPublic()) {
        throw new AuthorizationError('invalid_request', 'Public clients must use PKCE (code_challenge with code_challenge_method=S256).');
    }
    if (params.nonce != null && params.nonce.length > MAX_NONCE_LENGTH) {
        throw new AuthorizationError('invalid_request', 'The nonce parameter is too long.');
    }
    const prompt = parseScope(params.prompt);
    if (prompt.some((x) => PROMPT_VALUES.indexOf(x) < 0)) {
        throw new AuthorizationError('invalid_request', 'Unsupported prompt value.');
    }
    if (prompt.indexOf('none') >= 0 && prompt.length > 1) {
        throw new AuthorizationError('invalid_request', 'The prompt value none must not be combined with other values.');
    }
    let maxAge = null;
    if (params.max_age != null) {
        if (!/^\d+$/.test(params.max_age)) {
            throw new AuthorizationError('invalid_request', 'The max_age parameter must be a non-negative integer.');
        }
        maxAge = parseInt(params.max_age, 10);
    }
    return { scopes, prompt, maxAge };
}

/**
 * Returns the authorization parameters as hidden form fields
 * @param {Object<string,string>} params
 * @param {Array<string>=} prompt - overrides the prompt parameter
 * @returns {Array<{name: string, value: string}>}
 */
function hiddenFields(params, prompt) {
    const fields = Object.keys(params)
        .filter((name) => name !== 'prompt')
        .map((name) => ({ name, value: params[name] }));
    const promptValue = (prompt || parseScope(params.prompt)).join(' ');
    if (promptValue) {
        fields.push({ name: 'prompt', value: promptValue });
    }
    return fields;
}

/**
 * The authorization endpoint (OpenID Connect Core 3.1.2, RFC 6749 4.1.1, RFC 7636 4.3)
 * @returns {import('express').Router}
 */
function authorizeRouter() {
    const router = express.Router();

    router.all('/', async (req, res, next) => {
        try {
            if (req.method !== 'GET' && req.method !== 'POST') {
                res.set('Allow', 'GET, POST');
                return res.status(405).end();
            }
            const context = req.context;
            const settings = getOidcSettings(context.getApplication());
            const source = req.method === 'POST' ? req.body : req.query;
            const { params, duplicates } = readParams(source, AUTHORIZATION_PARAMS);

            // 1. client and redirect URI: errors are shown to the end-user, never redirected
            if (duplicates.indexOf('client_id') >= 0 || params.client_id == null) {
                return renderError(res, 'invalid_request', 'The client_id parameter is missing or invalid.');
            }
            const client = await findClient(context, params.client_id);
            if (client == null) {
                return renderError(res, 'invalid_client', 'The client is unknown or disabled.');
            }
            if (duplicates.indexOf('redirect_uri') >= 0 || params.redirect_uri == null) {
                return renderError(res, 'invalid_request', 'The redirect_uri parameter is missing or invalid.');
            }
            if (!client.hasRedirectUri(params.redirect_uri)) {
                return renderError(res, 'invalid_request', 'The redirect_uri does not match any of the redirect URIs registered for the client.');
            }
            const redirectUri = params.redirect_uri;
            const fail = (error, description) => redirectToClient(res, redirectUri, {
                error,
                error_description: description,
                state: params.state,
                iss: settings.issuer
            });

            // 2. validate the rest of the request: errors are redirected to the client
            const [ defaultScopes, allowedScopes ] = await Promise.all([ client.getDefaultScopes(), client.getAllowedScopes() ]);
            let request;
            try {
                request = validateRequest(params, duplicates, client, { defaultScopes, allowedScopes });
            } catch (err) {
                if (err instanceof AuthorizationError) {
                    return fail(err.error, err.errorDescription);
                }
                throw err;
            }
            const { scopes, prompt, maxAge } = request;
            const now = Math.floor(Date.now() / 1000);
            const csrfToken = getCsrfToken(req, res, settings);
            const page = (view, data) => {
                setPageHeaders(res);
                return res.render(view, Object.assign({
                    action: req.baseUrl || '/',
                    csrfToken,
                    client: { name: client.name || client.clientId, clientId: client.clientId, url: client.url }
                }, data));
            };

            // 3. authenticate the end-user
            const session = getSession(req);
            let user = session ? await findUser(context, session.userId) : null;
            let authTime = session ? session.authTime : null;
            let authenticatedNow = false;
            if (req.method === 'POST' && req.body.action === 'login') {
                if (!verifyCsrfToken(req)) {
                    return page('login', {
                        params: hiddenFields(params),
                        username: req.body.username,
                        error: 'Your session has expired. Please sign in again.'
                    });
                }
                const authenticated = await authenticateUser(context, req.body.username, req.body.password);
                if (authenticated == null) {
                    res.status(401);
                    return page('login', {
                        params: hiddenFields(params),
                        username: req.body.username,
                        error: 'Invalid username or password.'
                    });
                }
                user = authenticated;
                authTime = now;
                authenticatedNow = true;
                setSession(res, settings, user.id, authTime);
            }
            const loginRequired = user == null || (!authenticatedNow && (
                prompt.indexOf('login') >= 0 ||
                prompt.indexOf('select_account') >= 0 ||
                (maxAge != null && now - authTime > maxAge)));
            if (loginRequired) {
                if (prompt.indexOf('none') >= 0) {
                    return fail('login_required', 'The end-user is not authenticated.');
                }
                return page('login', {
                    params: hiddenFields(params),
                    username: params.login_hint || ''
                });
            }
            // the end-user has just been authenticated for this request; the login prompt
            // must not be repeated by the consent form
            const nextPrompt = authenticatedNow ? prompt.filter((x) => x !== 'login' && x !== 'select_account') : prompt;

            // 4. end-user consent
            const consents = context.model('OAuthConsent');
            let consentGiven = false;
            if (req.method === 'POST' && req.body.action === 'consent') {
                if (!verifyCsrfToken(req) || req.body.user !== user.subject) {
                    return fail('access_denied', 'The consent could not be verified.');
                }
                if (req.body.decision !== 'allow') {
                    return fail('access_denied', 'The end-user denied the authorization request.');
                }
                // silent: the authorization server records the decision of the authenticated end-user
                const existing = await consents.where('user').equal(user.id)
                    .and('client').equal(client.id).silent().getItem();
                const consentedScope = parseScope([ existing ? existing.scope : '', scopes.join(' ') ].join(' ')).join(' ');
                await consents.silent().save(existing ? { id: existing.id, scope: consentedScope } : {
                    user: user.id,
                    client: client.id,
                    scope: consentedScope
                });
                consentGiven = true;
            }
            if (client.requireConsent && !consentGiven) {
                const consent = await consents.where('user').equal(user.id)
                    .and('client').equal(client.id).silent().getTypedItem();
                if (prompt.indexOf('consent') >= 0 || consent == null || !consent.covers(scopes)) {
                    if (prompt.indexOf('none') >= 0) {
                        return fail('consent_required', 'The end-user has not consented to the requested scope.');
                    }
                    return page('consent', {
                        params: hiddenFields(params, nextPrompt.filter((x) => x !== 'consent')),
                        user: { subject: user.subject, name: user.name },
                        scopes: scopes.map((name) => {
                            const scope = allowedScopes.find((x) => x.name === name);
                            return { name, description: (scope && scope.description) || name };
                        })
                    });
                }
            }

            // 5. issue a single-use authorization code
            const code = randomToken();
            // silent: authorization codes are hidden, server-managed records
            await context.model('OAuthAuthorizationCode').silent().insert({
                code: hashToken(code),
                grantId: crypto.randomUUID(),
                client: client.id,
                user: user.id,
                redirectUri,
                scope: scopes.join(' '),
                nonce: params.nonce,
                codeChallenge: params.code_challenge,
                codeChallengeMethod: params.code_challenge ? 'S256' : null,
                authTime: new Date(authTime * 1000),
                expiresAt: new Date(Date.now() + settings.authorizationCodeLifetime * 1000),
                used: false
            });
            return redirectToClient(res, redirectUri, {
                code,
                state: params.state,
                iss: settings.issuer
            });
        } catch (err) {
            return next(err);
        }
    });

    return router;
}

export {
    authorizeRouter
};
