import { randomToken, safeEqual } from './crypto';
import { getIssuerPath } from './settings';

const SESSION_COOKIE = 'oidc_session';
const CSRF_COOKIE = 'oidc_csrf';

/**
 * End-user session at the OpenID provider. The session is kept in a cookie signed by cookie-parser
 * with the application key (settings/crypto/key), so it cannot be forged by the user agent.
 * @typedef {Object} ProviderSession
 * @property {number} userId
 * @property {number} authTime - seconds since epoch
 * @property {number} exp - seconds since epoch
 */

/**
 * @param {import('./settings').OidcSettings} settings
 * @returns {import('express').CookieOptions}
 */
function cookieOptions(settings) {
    return {
        httpOnly: true,
        sameSite: 'lax',
        secure: settings.issuer.startsWith('https:'),
        signed: true,
        // keep provider cookies within the provider context e.g. /auth
        path: getIssuerPath(settings)
    };
}

/**
 * Returns the current end-user session or null
 * @param {import('express').Request} req
 * @returns {ProviderSession|null}
 */
function getSession(req) {
    const value = req.signedCookies && req.signedCookies[SESSION_COOKIE];
    if (typeof value !== 'string') {
        return null;
    }
    try {
        const session = JSON.parse(value);
        if (typeof session.userId !== 'number' || typeof session.authTime !== 'number' || typeof session.exp !== 'number') {
            return null;
        }
        if (session.exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }
        return session;
    } catch (err) {
        return null;
    }
}

/**
 * Starts a new end-user session
 * @param {import('express').Response} res
 * @param {import('./settings').OidcSettings} settings
 * @param {number} userId
 * @param {number} authTime - seconds since epoch
 * @returns {ProviderSession}
 */
function setSession(res, settings, userId, authTime) {
    const session = {
        userId,
        authTime,
        exp: authTime + settings.sessionLifetime
    };
    res.cookie(SESSION_COOKIE, JSON.stringify(session), Object.assign(cookieOptions(settings), {
        maxAge: settings.sessionLifetime * 1000
    }));
    return session;
}

/**
 * @param {import('express').Response} res
 * @param {import('./settings').OidcSettings} settings
 */
function clearSession(res, settings) {
    res.clearCookie(SESSION_COOKIE, cookieOptions(settings));
}

/**
 * Returns the anti-CSRF token of the user agent (double-submit cookie) and creates it if it does not exist.
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('./settings').OidcSettings} settings
 * @returns {string}
 */
function getCsrfToken(req, res, settings) {
    let token = req.signedCookies && req.signedCookies[CSRF_COOKIE];
    if (typeof token !== 'string' || token.length < 32) {
        token = randomToken(32);
        res.cookie(CSRF_COOKIE, token, cookieOptions(settings));
        // make the new token visible to the rest of this request
        req.signedCookies = Object.assign({}, req.signedCookies, { [CSRF_COOKIE]: token });
    }
    return token;
}

/**
 * Validates the anti-CSRF token posted by a login or consent form
 * @param {import('express').Request} req
 * @returns {boolean}
 */
function verifyCsrfToken(req) {
    const expected = req.signedCookies && req.signedCookies[CSRF_COOKIE];
    return typeof expected === 'string' && safeEqual(expected, req.body && req.body._csrf);
}

export {
    getSession,
    setSession,
    clearSession,
    getCsrfToken,
    verifyCsrfToken
};
