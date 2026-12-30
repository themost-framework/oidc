import {ApplicationService} from '@themost/common';
import {SignJWT} from 'jose';
import {KeyStoreService} from './KeyStoreService';
import {getOidcSettings} from '../oidc/settings';
import {randomToken, hashToken, atHash} from '../oidc/crypto';

/**
 * @param {Date} date
 * @returns {number} seconds since epoch
 */
function epoch(date) {
    return Math.floor(new Date(date).getTime() / 1000);
}

/**
 * Issues, looks up and revokes tokens.
 *
 * Access and refresh tokens are opaque random strings; only their SHA-256 hashes are stored
 * (OAuthAccessToken and OAuthRefreshToken models). ID tokens are JWTs signed with the key of KeyStoreService.
 *
 * Token models are hidden and readable only by administrators, so this service accesses them in
 * silent mode: it acts as the authorization server itself, not on behalf of an interactive user.
 */
class TokenService extends ApplicationService {
    /**
     * @param {import('@themost/common').ApplicationBase} app
     */
    constructor(app) {
        super(app);
    }

    /**
     * @returns {import('../oidc/settings').OidcSettings}
     */
    getSettings() {
        return getOidcSettings(this.getApplication());
    }

    /**
     * Creates a signed ID token (OpenID Connect Core 2, 3.1.3.6)
     * @param {{client: *, user: *, authTime: Date, nonce?: string, accessToken: string}} options
     * @returns {Promise<string>}
     */
    async createIdToken(options) {
        const settings = this.getSettings();
        const { kid, alg, key } = await this.getApplication().getService(KeyStoreService).getSigningKey();
        const payload = {
            auth_time: epoch(options.authTime),
            at_hash: atHash(options.accessToken)
        };
        if (options.nonce) {
            payload.nonce = options.nonce;
        }
        return new SignJWT(payload)
            .setProtectedHeader({ alg, kid, typ: 'JWT' })
            .setIssuer(settings.issuer)
            .setSubject(options.user.subject)
            .setAudience(options.client.clientId)
            .setIssuedAt()
            .setExpirationTime(`${settings.idTokenLifetime}s`)
            .sign(key);
    }

    /**
     * Issues an access token, an ID token (if openid scope is granted) and a refresh token
     * (if the client may use the refresh_token grant) and returns a token response (RFC 6749 5.1)
     * @param {import('@themost/data').DataContext} context
     * @param {{client: *, user: *, scope: string, grantId: string, authTime: Date, nonce?: string, refreshScope?: string, refreshExpiresAt?: Date}} options
     * @returns {Promise<Object>}
     */
    async issueTokens(context, options) {
        const settings = this.getSettings();
        const now = Date.now();
        const accessToken = randomToken();
        await context.model('OAuthAccessToken').silent().insert({
            token: hashToken(accessToken),
            grantId: options.grantId,
            client: options.client.id,
            user: options.user.id,
            scope: options.scope,
            authTime: options.authTime,
            expiresAt: new Date(now + settings.accessTokenLifetime * 1000),
            revoked: false
        });
        const response = {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: settings.accessTokenLifetime,
            scope: options.scope
        };
        if (options.client.allowsGrantType('refresh_token')) {
            const refreshToken = randomToken();
            await context.model('OAuthRefreshToken').silent().insert({
                token: hashToken(refreshToken),
                grantId: options.grantId,
                client: options.client.id,
                user: options.user.id,
                // RFC 6749 6: a new refresh token keeps the scope of the one it replaces
                scope: options.refreshScope || options.scope,
                authTime: options.authTime,
                // rotated refresh tokens keep the absolute expiration of the grant
                expiresAt: options.refreshExpiresAt || new Date(now + settings.refreshTokenLifetime * 1000),
                revoked: false
            });
            response.refresh_token = refreshToken;
        }
        if (options.scope.split(' ').indexOf('openid') >= 0) {
            response.id_token = await this.createIdToken({
                client: options.client,
                user: options.user,
                authTime: options.authTime,
                nonce: options.nonce,
                accessToken
            });
        }
        return response;
    }

    /**
     * Issues an access token to a client acting on its own behalf (client_credentials grant).
     * RFC 6749 4.4.3: no refresh token is issued; there is no end-user, so there is no ID token.
     * @param {import('@themost/data').DataContext} context
     * @param {{client: *, scope: string}} options
     * @returns {Promise<Object>}
     */
    async issueClientToken(context, options) {
        const settings = this.getSettings();
        const accessToken = randomToken();
        await context.model('OAuthAccessToken').silent().insert({
            token: hashToken(accessToken),
            grantId: randomToken(),
            client: options.client.id,
            user: null,
            scope: options.scope,
            authTime: null,
            expiresAt: new Date(Date.now() + settings.accessTokenLifetime * 1000),
            revoked: false
        });
        return {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: settings.accessTokenLifetime,
            scope: options.scope
        };
    }

    /**
     * Finds an access token by its value (active or not)
     * @param {import('@themost/data').DataContext} context
     * @param {string} token
     * @returns {Promise<import('../oidc/models/OAuthAccessToken').OAuthAccessToken|null>}
     */
    findAccessToken(context, token) {
        if (typeof token !== 'string' || token.length === 0) {
            return Promise.resolve(null);
        }
        return context.model('OAuthAccessToken').where('token').equal(hashToken(token)).silent().getTypedItem();
    }

    /**
     * Finds a refresh token by its value (active or not)
     * @param {import('@themost/data').DataContext} context
     * @param {string} token
     * @returns {Promise<import('../oidc/models/OAuthRefreshToken').OAuthRefreshToken|null>}
     */
    findRefreshToken(context, token) {
        if (typeof token !== 'string' || token.length === 0) {
            return Promise.resolve(null);
        }
        return context.model('OAuthRefreshToken').where('token').equal(hashToken(token)).silent().getTypedItem();
    }

    /**
     * Revokes a single access or refresh token
     * @param {import('@themost/data').DataContext} context
     * @param {string} modelName - OAuthAccessToken or OAuthRefreshToken
     * @param {string} id - GUID
     */
    async revokeToken(context, modelName, id) {
        await context.model(modelName).silent().save({ id, revoked: true });
    }

    /**
     * Revokes every token issued for an authorization grant and invalidates its authorization code
     * (used on authorization code replay, refresh token replay and refresh token revocation)
     * @param {import('@themost/data').DataContext} context
     * @param {string} grantId
     */
    async revokeGrant(context, grantId) {
        for (const modelName of [ 'OAuthAccessToken', 'OAuthRefreshToken' ]) {
            const items = await context.model(modelName)
                .where('grantId').equal(grantId)
                .and('revoked').equal(false)
                .select('id')
                .silent()
                .getAllItems();
            for (const item of items) {
                await this.revokeToken(context, modelName, item.id);
            }
        }
    }

    /**
     * Revokes every token a user has granted to a client (e.g. when consent is withdrawn)
     * @param {import('@themost/data').DataContext} context
     * @param {number} user
     * @param {number} client
     */
    async revokeUserClientTokens(context, user, client) {
        for (const modelName of [ 'OAuthAccessToken', 'OAuthRefreshToken' ]) {
            const items = await context.model(modelName)
                .where('user').equal(user)
                .and('client').equal(client)
                .and('revoked').equal(false)
                .select('id')
                .silent()
                .getAllItems();
            for (const item of items) {
                await this.revokeToken(context, modelName, item.id);
            }
        }
    }
}

export {
    TokenService
}
