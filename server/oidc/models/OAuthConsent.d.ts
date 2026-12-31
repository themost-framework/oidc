import {DataObject} from '@themost/data';
import {OAuthClient} from './OAuthClient';

/**
 * The scope an end-user has consented to grant to a client
 */
export declare class OAuthConsent extends DataObject {
    id?: number;
    user?: any;
    client?: OAuthClient | any;
    scope?: string;
    dateCreated?: Date;
    dateModified?: Date;

    constructor();

    /**
     * Returns true if this consent covers every given scope value
     */
    covers(scopes: string[]): boolean;
}
