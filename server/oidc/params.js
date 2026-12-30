import { OAuthError } from './errors';

/**
 * Reads single-valued request parameters. RFC 6749 3.1 and 3.2: request and response
 * parameters must not be included more than once, so repeated parameters are reported.
 * @param {Object} source - req.query or req.body
 * @param {Array<string>} names
 * @returns {{params: Object<string,string>, duplicates: Array<string>}}
 */
function readParams(source, names) {
    const params = {};
    const duplicates = [];
    names.forEach((name) => {
        const value = source && source[name];
        if (Array.isArray(value)) {
            duplicates.push(name);
            return;
        }
        // empty values are treated as omitted (RFC 6749 3.1)
        if (typeof value === 'string' && value.length > 0) {
            params[name] = value;
        }
    });
    return { params, duplicates };
}

/**
 * Reads the parameters of a token, revocation or introspection request and throws invalid_request
 * if one is repeated
 * @param {import('express').Request} req
 * @param {Array<string>} names
 * @returns {Object<string,string>}
 */
function readBodyParams(req, names) {
    if (!req.is('application/x-www-form-urlencoded')) {
        throw new OAuthError('invalid_request', 'The request must use the application/x-www-form-urlencoded content type.');
    }
    const { params, duplicates } = readParams(req.body, names);
    if (duplicates.length) {
        throw new OAuthError('invalid_request', `The ${duplicates[0]} parameter is included more than once.`);
    }
    return params;
}

/**
 * Splits a space-delimited scope string into unique scope values (RFC 6749 3.3)
 * @param {string=} scope
 * @returns {Array<string>}
 */
function parseScope(scope) {
    if (typeof scope !== 'string') {
        return [];
    }
    return scope.split(' ').filter((x, index, arr) => x.length > 0 && arr.indexOf(x) === index);
}

/**
 * Sets the response headers required for responses which carry tokens or credentials (RFC 6749 5.1)
 * @param {import('express').Response} res
 */
function noStore(res) {
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
}

export {
    readParams,
    readBodyParams,
    parseScope,
    noStore
};
