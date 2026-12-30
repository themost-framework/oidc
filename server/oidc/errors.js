import { TraceUtils } from '@themost/common';

/**
 * An OAuth 2.0 error response (RFC 6749 4.1.2.1, 5.2; RFC 6750 3.1)
 */
class OAuthError extends Error {
    /**
     * @param {string} error - the error code e.g. invalid_request
     * @param {string=} description - a human-readable description (error_description)
     * @param {number=} status - the HTTP status code (default 400)
     */
    constructor(error, description, status) {
        super(description || error);
        this.error = error;
        this.errorDescription = description;
        this.status = status || 400;
        /**
         * Additional response headers e.g. WWW-Authenticate
         * @type {Object<string,string>}
         */
        this.headers = {};
    }

    toJSON() {
        const result = { error: this.error };
        if (this.errorDescription) {
            result.error_description = this.errorDescription;
        }
        return result;
    }
}

/**
 * Formats a WWW-Authenticate challenge for bearer token errors (RFC 6750 3)
 * @param {string} realm
 * @param {OAuthError=} err
 * @returns {string}
 */
function bearerChallenge(realm, err) {
    const quote = (value) => String(value).replace(/["\\]/g, '');
    let challenge = `Bearer realm="${quote(realm)}"`;
    if (err) {
        challenge += `, error="${quote(err.error)}"`;
        if (err.errorDescription) {
            challenge += `, error_description="${quote(err.errorDescription)}"`;
        }
    }
    return challenge;
}

/**
 * Returns an Express error handler which writes OAuth errors as JSON responses.
 * Unexpected errors are logged and returned as server_error without internal details.
 * @returns {import('express').ErrorRequestHandler}
 */
function oauthErrorHandler() {
    // eslint-disable-next-line no-unused-vars
    return (err, req, res, next) => {
        if (res.headersSent) {
            return next(err);
        }
        let oauthError = err;
        if (!(err instanceof OAuthError)) {
            if (err && err.type === 'entity.parse.failed') {
                oauthError = new OAuthError('invalid_request', 'The request body could not be parsed.');
            } else {
                TraceUtils.error(err);
                oauthError = new OAuthError('server_error', 'The authorization server encountered an unexpected condition.', 500);
            }
        }
        res.set('Cache-Control', 'no-store');
        res.set('Pragma', 'no-cache');
        res.set(oauthError.headers || {});
        if (oauthError.error === 'unauthorized') {
            // RFC 6750 3.1: a request without authentication information gets a challenge without error details
            return res.status(401).end();
        }
        return res.status(oauthError.status).json(oauthError);
    };
}

export {
    OAuthError,
    bearerChallenge,
    oauthErrorHandler
};
