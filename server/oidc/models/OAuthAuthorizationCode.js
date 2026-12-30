import {EdmMapping, DataObject} from '@themost/data';

/**
 * A short-lived, single-use authorization code
 * @class
 * @property {string} id - GUID
 * @property {string} code - SHA-256 hash of the code
 * @property {string} grantId
 * @property {import('./OAuthClient').OAuthClient|any} client
 * @property {*} user
 * @property {string} redirectUri
 * @property {string} scope
 * @property {string} nonce
 * @property {string} codeChallenge
 * @property {string} codeChallengeMethod
 * @property {Date} authTime
 * @property {Date} expiresAt
 * @property {boolean} used
 * @property {Date} dateCreated
 */
@EdmMapping.entityType('OAuthAuthorizationCode')
class OAuthAuthorizationCode extends DataObject {
    /**
     * @constructor
     */
    constructor() {
        super();
    }

    /**
     * @returns {boolean}
     */
    isExpired() {
        return new Date(this.expiresAt).getTime() <= Date.now();
    }
}

export {
    OAuthAuthorizationCode
}
