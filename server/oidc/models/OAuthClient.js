import {EdmMapping, DataObject} from '@themost/data';
import {verifySecret} from '../crypto';

/**
 * An OAuth 2.0 / OpenID Connect client (relying party)
 * @class
 * @property {number} id
 * @property {string} name
 * @property {string} description
 * @property {string} clientId
 * @property {string} clientSecret - scrypt hash of the client secret
 * @property {Array<string>} redirectUris
 * @property {Array<string>} grantTypes
 * @property {Array<string>} responseTypes
 * @property {Array<*>} defaultScopes - scopes granted when a request has no scope parameter
 * @property {Array<*>} optionalScopes - scopes the client may request in addition to its default scopes
 * @property {string} tokenEndpointAuthMethod - client_secret_basic, client_secret_post or none
 * @property {boolean} requireConsent
 * @property {boolean} enabled
 * @property {Date} dateCreated
 * @property {Date} dateModified
 */
@EdmMapping.entityType('OAuthClient')
class OAuthClient extends DataObject {
    /**
     * @constructor
     */
    constructor() {
        super();
    }

    /**
     * Returns true if this is a public client, i.e. a client which cannot keep a secret
     * @returns {boolean}
     */
    isPublic() {
        return this.tokenEndpointAuthMethod === 'none';
    }

    /**
     * Checks a redirect URI against the registered ones using simple string comparison
     * (OpenID Connect Core 3.1.2.1, RFC 6749 3.1.2.3)
     * @param {string} redirectUri
     * @returns {boolean}
     */
    hasRedirectUri(redirectUri) {
        return Array.isArray(this.redirectUris) && this.redirectUris.indexOf(redirectUri) >= 0;
    }

    /**
     * @param {string} grantType
     * @returns {boolean}
     */
    allowsGrantType(grantType) {
        return Array.isArray(this.grantTypes) && this.grantTypes.indexOf(grantType) >= 0;
    }

    /**
     * @param {string} responseType
     * @returns {boolean}
     */
    allowsResponseType(responseType) {
        return Array.isArray(this.responseTypes) && this.responseTypes.indexOf(responseType) >= 0;
    }

    /**
     * Returns the enabled scopes of one of the scope collections of this client.
     * Runs in silent mode: scopes are read by the authorization server while it serves the client.
     * @param {string} attribute - defaultScopes or optionalScopes
     * @returns {Promise<Array<{id: string, name: string, description: string}>>}
     */
    async getScopesOf(attribute) {
        return this.property(attribute)
            .where('enabled').equal(true)
            .select('id', 'name', 'description')
            .orderBy('name')
            .silent()
            .getAllItems();
    }

    /**
     * Returns the scopes granted to this client when a request does not include the scope parameter (RFC 6749 3.3)
     * @returns {Promise<Array<{id: string, name: string, description: string}>>}
     */
    getDefaultScopes() {
        return this.getScopesOf('defaultScopes');
    }

    /**
     * Returns the scopes this client is allowed to request: its default and its optional scopes
     * @returns {Promise<Array<{id: string, name: string, description: string}>>}
     */
    async getAllowedScopes() {
        const [ defaultScopes, optionalScopes ] = await Promise.all([
            this.getDefaultScopes(),
            this.getScopesOf('optionalScopes')
        ]);
        const names = defaultScopes.map((x) => x.name);
        return defaultScopes.concat(optionalScopes.filter((x) => names.indexOf(x.name) < 0));
    }

    /**
     * Verifies a client secret against the stored hash
     * @param {string} clientSecret
     * @returns {Promise<boolean>}
     */
    verifySecret(clientSecret) {
        if (this.isPublic()) {
            return Promise.resolve(false);
        }
        return verifySecret(clientSecret, this.clientSecret);
    }
}

export {
    OAuthClient
}
