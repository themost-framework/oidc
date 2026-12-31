import {DataObject} from '@themost/data';

export interface OAuthClientScope {
    id: string;
    name: string;
    description: string;
}

/**
 * An OAuth 2.0 / OpenID Connect client (relying party)
 */
export declare class OAuthClient extends DataObject {
    id?: number;
    name?: string;
    description?: string;
    clientId?: string;
    /**
     * scrypt hash of the client secret
     */
    clientSecret?: string;
    redirectUris?: string[];
    grantTypes?: string[];
    responseTypes?: string[];
    /**
     * scopes granted when a request has no scope parameter
     */
    defaultScopes?: any[];
    /**
     * scopes the client may request in addition to its default scopes
     */
    optionalScopes?: any[];
    /**
     * client_secret_basic, client_secret_post or none
     */
    tokenEndpointAuthMethod?: string;
    requireConsent?: boolean;
    enabled?: boolean;
    dateCreated?: Date;
    dateModified?: Date;

    constructor();

    /**
     * Returns true if this is a public client, i.e. a client which cannot keep a secret
     */
    isPublic(): boolean;

    /**
     * Checks a redirect URI against the registered ones using simple string comparison
     * (OpenID Connect Core 3.1.2.1, RFC 6749 3.1.2.3)
     */
    hasRedirectUri(redirectUri: string): boolean;

    allowsGrantType(grantType: string): boolean;

    allowsResponseType(responseType: string): boolean;

    /**
     * Returns the enabled scopes of one of the scope collections of this client.
     * Runs in silent mode: scopes are read by the authorization server while it serves the client.
     * @param attribute - defaultScopes or optionalScopes
     */
    getScopesOf(attribute: string): Promise<OAuthClientScope[]>;

    /**
     * Returns the scopes granted to this client when a request does not include the scope parameter (RFC 6749 3.3)
     */
    getDefaultScopes(): Promise<OAuthClientScope[]>;

    /**
     * Returns the scopes this client is allowed to request: its default and its optional scopes
     */
    getAllowedScopes(): Promise<OAuthClientScope[]>;

    /**
     * Verifies a client secret against the stored hash
     */
    verifySecret(clientSecret: string): Promise<boolean>;
}
