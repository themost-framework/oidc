import express from 'express';
import { getOidcSettings } from '../oidc/settings';
import { KeyStoreService } from '../services/KeyStoreService';

/**
 * Returns the names of the enabled scopes which are published in the provider metadata (OAuthScope.discoverable)
 * @param {import('@themost/data').DataContext} context
 * @returns {Promise<Array<string>>}
 */
async function getDiscoverableScopes(context) {
    // silent: the provider metadata is public
    const items = await context.model('OAuthScope')
        .where('enabled').equal(true)
        .and('discoverable').equal(true)
        .select('name')
        .orderBy('name')
        .silent()
        .getAllItems();
    return items.map((x) => x.name);
}

/**
 * Returns the OpenID Provider metadata (OpenID Connect Discovery 1.0, 3)
 * @param {import('../oidc/settings').OidcSettings} settings
 * @param {Array<string>} scopesSupported
 * @returns {Object}
 */
function getProviderMetadata(settings, scopesSupported) {
    const issuer = settings.issuer;
    return {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        userinfo_endpoint: `${issuer}/userinfo`,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        revocation_endpoint: `${issuer}/revoke`,
        introspection_endpoint: `${issuer}/introspect`,
        scopes_supported: scopesSupported,
        response_types_supported: [ 'code' ],
        response_modes_supported: [ 'query' ],
        grant_types_supported: [ 'authorization_code', 'refresh_token', 'client_credentials' ],
        subject_types_supported: [ 'public' ],
        id_token_signing_alg_values_supported: [ 'RS256' ],
        token_endpoint_auth_methods_supported: [ 'client_secret_basic', 'client_secret_post', 'none' ],
        revocation_endpoint_auth_methods_supported: [ 'client_secret_basic', 'client_secret_post', 'none' ],
        introspection_endpoint_auth_methods_supported: [ 'client_secret_basic', 'client_secret_post' ],
        code_challenge_methods_supported: [ 'S256' ],
        claims_supported: [
            'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'at_hash',
            'name', 'given_name', 'family_name', 'middle_name', 'preferred_username', 'picture', 'locale',
            'email', 'email_verified'
        ],
        prompt_values_supported: [ 'none', 'login', 'consent', 'select_account' ],
        claims_parameter_supported: false,
        request_parameter_supported: false,
        request_uri_parameter_supported: false,
        authorization_response_iss_parameter_supported: true
    };
}

/**
 * Serves /.well-known/openid-configuration and /.well-known/jwks.json
 * @returns {import('express').Router}
 */
function discoveryRouter() {
    const router = express.Router();

    router.get('/openid-configuration', async (req, res, next) => {
        try {
            const settings = getOidcSettings(req.context.getApplication());
            const scopesSupported = await getDiscoverableScopes(req.context);
            res.set('Cache-Control', 'public, max-age=300');
            return res.json(getProviderMetadata(settings, scopesSupported));
        } catch (err) {
            return next(err);
        }
    });

    router.get('/jwks.json', async (req, res, next) => {
        try {
            const keySet = await req.context.getApplication().getService(KeyStoreService).getPublicKeySet();
            res.set('Cache-Control', 'public, max-age=300');
            return res.json(keySet);
        } catch (err) {
            return next(err);
        }
    });

    return router;
}

export {
    discoveryRouter,
    getProviderMetadata
};
