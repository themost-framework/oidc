import {DataObject} from '@themost/data';
import {OAuthClient} from './OAuthClient';

/**
 * An opaque refresh token. Refresh tokens are rotated on every use.
 */
export declare class OAuthRefreshToken extends DataObject {
    /**
     * GUID
     */
    id?: string;
    /**
     * SHA-256 hash of the token
     */
    token?: string;
    grantId?: string;
    client?: OAuthClient | any;
    user?: any;
    scope?: string;
    authTime?: Date;
    expiresAt?: Date;
    revoked?: boolean;
    dateCreated?: Date;

    constructor();

    /**
     * Returns true if the token is neither revoked nor expired
     */
    isActive(): boolean;
}
