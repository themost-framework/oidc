import {EdmMapping, DataObject} from '@themost/data';

/**
 * An opaque refresh token. Refresh tokens are rotated on every use.
 * @class
 * @property {string} id - GUID
 * @property {string} token - SHA-256 hash of the token
 * @property {string} grantId
 * @property {import('./OAuthClient').OAuthClient|any} client
 * @property {*} user
 * @property {string} scope
 * @property {Date} authTime
 * @property {Date} expiresAt
 * @property {boolean} revoked
 * @property {Date} dateCreated
 */
@EdmMapping.entityType('OAuthRefreshToken')
class OAuthRefreshToken extends DataObject {
    /**
     * @constructor
     */
    constructor() {
        super();
    }

    /**
     * Returns true if the token is neither revoked nor expired
     * @returns {boolean}
     */
    isActive() {
        return !this.revoked && new Date(this.expiresAt).getTime() > Date.now();
    }
}

export {
    OAuthRefreshToken
}
