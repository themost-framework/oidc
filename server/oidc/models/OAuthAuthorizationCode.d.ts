import {DataObject} from '@themost/data';
import {OAuthClient} from './OAuthClient';

/**
 * A short-lived, single-use authorization code
 */
export declare class OAuthAuthorizationCode extends DataObject {
    /**
     * GUID
     */
    id?: string;
    /**
     * SHA-256 hash of the code
     */
    code?: string;
    grantId?: string;
    client?: OAuthClient | any;
    user?: any;
    redirectUri?: string;
    scope?: string;
    nonce?: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    authTime?: Date;
    expiresAt?: Date;
    used?: boolean;
    dateCreated?: Date;

    constructor();

    isExpired(): boolean;
}
