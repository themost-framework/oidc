import {EdmMapping, DataObject} from '@themost/data';

/**
 * The scope an end-user has consented to grant to a client
 * @class
 * @property {number} id
 * @property {*} user
 * @property {import('./OAuthClient').OAuthClient|any} client
 * @property {string} scope
 * @property {Date} dateCreated
 * @property {Date} dateModified
 */
@EdmMapping.entityType('OAuthConsent')
class OAuthConsent extends DataObject {
    /**
     * @constructor
     */
    constructor() {
        super();
    }

    /**
     * Returns true if this consent covers every given scope value
     * @param {Array<string>} scopes
     * @returns {boolean}
     */
    covers(scopes) {
        const consented = (this.scope || '').split(' ');
        return scopes.every((x) => consented.indexOf(x) >= 0);
    }
}

export {
    OAuthConsent
}
