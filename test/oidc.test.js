/* eslint-env jest */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const request = require('supertest');

// isolated database and signing key for every run, under the git-ignored .tmp directory of the project
const tmpRoot = path.resolve(__dirname, '..', '.tmp');
fs.mkdirSync(tmpRoot, { recursive: true });
const tmp = fs.mkdtempSync(path.join(tmpRoot, 'themost-oidc-test-'));
process.env.SQLITE_DATABASE = path.join(tmp, 'test.db');
process.env.OIDC_KEY_PATH = path.join(tmp, 'signing-key.json');
process.env.OIDC_ISSUER = 'http://localhost:3000/auth';

const { getApplication } = require('../server/app');

// development-only test credentials (see README.md)
const USER = { username: 'alice', password: 'test-gU12ZTLRvrL0' };
const CONFIDENTIAL = {
    clientId: 'test-confidential-client',
    clientSecret: 'test-secret-9xc_whVyiNrvcsykSxOug7u9XLMTogt5',
    redirectUri: 'http://localhost:8080/callback'
};
const PUBLIC = { clientId: 'test-public-client', redirectUri: 'http://localhost:8081/callback' };
const SERVICE = { clientId: 'test-service-client', clientSecret: 'test-secret-V5Z0CC9d1vquJUWwdsfIkPTLkxY1xWPr' };
const ISSUER = process.env.OIDC_ISSUER;
// the provider context path e.g. /auth
const BASE = new URL(ISSUER).pathname;

function pkce() {
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    return { verifier, challenge };
}

function basic(clientId, secret) {
    return 'Basic ' + Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString('base64');
}

function csrfOf(html) {
    const match = /name="_csrf" value="([^"]+)"/.exec(html);
    expect(match).toBeTruthy();
    return match[1];
}

function locationParams(res) {
    expect(res.status).toBe(302);
    return new URL(res.headers.location).searchParams;
}

/**
 * Runs the authorization request through login and consent and returns the code
 */
async function authorize(agent, query, options) {
    const opts = Object.assign({ login: true, consent: true }, options);
    let res = await agent.get(`${BASE}/authorize`).query(query);
    if (res.status === 200 && /value="login"/.test(res.text)) {
        expect(opts.login).toBeTruthy();
        res = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
            _csrf: csrfOf(res.text), action: 'login', username: USER.username, password: USER.password
        }));
    }
    if (res.status === 200 && /value="consent"/.test(res.text)) {
        expect(opts.consent).toBeTruthy();
        const user = /name="user" value="([^"]+)"/.exec(res.text)[1];
        res = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
            _csrf: csrfOf(res.text), action: 'consent', decision: 'allow', user
        }));
    }
    const params = locationParams(res);
    expect(params.get('error')).toBeNull();
    expect(params.get('state')).toBe(query.state);
    expect(params.get('iss')).toBe(ISSUER);
    return params.get('code');
}

describe('OpenID provider', () => {
    let app;
    let jose;

    beforeAll(async () => {
        app = getApplication();
        jose = require('jose');
    });

    afterAll(async () => {
        // release the data cache timer, so the test process can exit
        const { DataCacheStrategy } = require('@themost/data');
        const dataApplication = app.get('ExpressDataApplication');
        await dataApplication.getConfiguration().getStrategy(DataCacheStrategy).finalize();
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    describe('context path', () => {
        it('serves the provider endpoints under the issuer path only', async () => {
            expect(BASE).toBe('/auth');
            for (const endpoint of [ '/.well-known/openid-configuration', '/.well-known/jwks.json', '/authorize', '/userinfo' ]) {
                await request(app).get(endpoint).expect(404);
            }
            await request(app).post('/token').type('form').send({ grant_type: 'refresh_token' }).expect(404);
        });

        it('limits provider cookies to the issuer path', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query({
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri,
                response_type: 'code', scope: 'openid', state: 'cookies'
            }).expect(200);
            const cookies = res.headers['set-cookie'];
            expect(cookies.length).toBeGreaterThan(0);
            for (const cookie of cookies) {
                expect(cookie).toMatch(new RegExp(`; Path=${BASE};`));
            }
        });

        it('can be mounted by another application', async () => {
            const express = require('express');
            const host = express();
            host.get('/', (req, res) => res.send('host application'));
            host.use(app);
            await request(host).get('/').expect(200, 'host application');
            const res = await request(host).get(`${BASE}/.well-known/openid-configuration`).expect(200);
            expect(res.body.authorization_endpoint).toBe(`${ISSUER}/authorize`);
            // the login form posts back to the provider context
            const page = await request(host).get(`${BASE}/authorize`).query({
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri,
                response_type: 'code', scope: 'openid', state: 'host'
            }).expect(200);
            expect(page.text).toContain(`action="${BASE}/authorize"`);
        });
    });

    describe('end-user models', () => {
        let context;

        beforeAll(() => {
            context = app.get('ExpressDataApplication').createContext();
        });

        afterAll(async () => {
            await new Promise((resolve) => context.finalize(() => resolve()));
        });

        it('keeps the User model of the framework and extends it with OAuthUser', () => {
            const userModel = context.model('User');
            for (const name of [ 'subject', 'givenName', 'familyName', 'email', 'emailVerified' ]) {
                expect(userModel.getAttribute(name)).toBeFalsy();
            }
            const oidcUserModel = context.model('OAuthUser');
            expect(oidcUserModel.inherits).toBe('User');
            for (const name of [ 'name', 'enabled', 'groups', 'subject', 'givenName', 'familyName', 'email', 'emailVerified' ]) {
                expect(oidcUserModel.getAttribute(name)).toBeTruthy();
            }
        });

        it('stores an end-user as both User and OAuthUser', async () => {
            // models are migrated and seeded on first use: OAuthUser holds the seed of the end-user
            const oidcUser = await context.model('OAuthUser').where('name').equal(USER.username).silent().getItem();
            const user = await context.model('User').where('name').equal(USER.username).silent().getItem();
            expect(user).toBeTruthy();
            expect(oidcUser.id).toBe(user.id);
            expect(oidcUser.givenName).toBe('Alice');
            expect(oidcUser.subject).toBeTruthy();
        });

        it('does not let a plain User sign in at the provider', async () => {
            const password = crypto.randomBytes(12).toString('base64url');
            await context.model('User').silent().save({
                name: 'plain-user', groups: [ { name: 'Users' } ], userCredentials: { userPassword: password }
            });
            const agent = request.agent(app);
            const query = {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri,
                response_type: 'code', scope: 'openid', state: 'plain'
            };
            const page = await agent.get(`${BASE}/authorize`).query(query).expect(200);
            const res = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                _csrf: csrfOf(page.text), action: 'login', username: 'plain-user', password
            }));
            expect(res.status).toBe(401);
        });
    });

    describe('discovery', () => {
        it('serves the provider metadata', async () => {
            const res = await request(app).get(`${BASE}/.well-known/openid-configuration`).expect(200);
            expect(res.body.issuer).toBe(ISSUER);
            expect(res.body.authorization_endpoint).toBe(`${ISSUER}/authorize`);
            expect(res.body.token_endpoint).toBe(`${ISSUER}/token`);
            expect(res.body.userinfo_endpoint).toBe(`${ISSUER}/userinfo`);
            expect(res.body.jwks_uri).toBe(`${ISSUER}/.well-known/jwks.json`);
            expect(res.body.response_types_supported).toEqual([ 'code' ]);
            expect(res.body.subject_types_supported).toEqual([ 'public' ]);
            expect(res.body.id_token_signing_alg_values_supported).toEqual([ 'RS256' ]);
            expect(res.body.code_challenge_methods_supported).toEqual([ 'S256' ]);
            // enabled and discoverable OAuthScope items by name; api:read and api:write are not discoverable
            expect(res.body.scopes_supported).toEqual([ 'email', 'openid', 'profile' ]);
            expect(res.headers['access-control-allow-origin']).toBe('*');
        });

        it('publishes public signing keys only', async () => {
            const res = await request(app).get(`${BASE}/.well-known/jwks.json`).expect(200);
            expect(res.body.keys.length).toBe(1);
            const [ key ] = res.body.keys;
            expect(key.kty).toBe('RSA');
            expect(key.alg).toBe('RS256');
            expect(key.use).toBe('sig');
            expect(key.kid).toBeTruthy();
            for (const member of [ 'd', 'p', 'q', 'dp', 'dq', 'qi' ]) {
                expect(key[member]).toBeUndefined();
            }
        });
    });

    describe('authorization endpoint', () => {
        const base = { response_type: 'code', scope: 'openid', state: 'af0ifjsldkj' };

        it('does not redirect to an unregistered redirect_uri', async () => {
            const res = await request(app).get(`${BASE}/authorize`)
                .query(Object.assign({}, base, { client_id: PUBLIC.clientId, redirect_uri: 'https://attacker.example/cb' }));
            expect(res.status).toBe(400);
            expect(res.headers.location).toBeUndefined();
        });

        it('does not redirect for an unknown client', async () => {
            const res = await request(app).get(`${BASE}/authorize`)
                .query(Object.assign({}, base, { client_id: 'unknown', redirect_uri: PUBLIC.redirectUri }));
            expect(res.status).toBe(400);
            expect(res.headers.location).toBeUndefined();
        });

        it('requires the openid scope', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, scope: 'profile'
            }));
            const params = locationParams(res);
            expect(params.get('error')).toBe('invalid_scope');
            expect(params.get('state')).toBe(base.state);
            expect(params.get('iss')).toBe(ISSUER);
        });

        it('rejects unsupported response types', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, response_type: 'id_token'
            }));
            expect(locationParams(res).get('error')).toBe('unsupported_response_type');
        });

        it('requires PKCE for public clients', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: PUBLIC.clientId, redirect_uri: PUBLIC.redirectUri
            }));
            expect(locationParams(res).get('error')).toBe('invalid_request');
        });

        it('rejects the plain code challenge method', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: PUBLIC.clientId, redirect_uri: PUBLIC.redirectUri,
                code_challenge: pkce().verifier, code_challenge_method: 'plain'
            }));
            expect(locationParams(res).get('error')).toBe('invalid_request');
        });

        it('returns login_required for prompt=none without a session', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, prompt: 'none'
            }));
            expect(locationParams(res).get('error')).toBe('login_required');
        });

        it('escapes request parameters on the login page', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query(Object.assign({}, base, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, state: '"><script>alert(1)</script>'
            })).expect(200);
            expect(res.text).not.toContain('<script>alert(1)</script>');
        });

        it('rejects invalid credentials', async () => {
            const agent = request.agent(app);
            const query = Object.assign({}, base, { client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri });
            const page = await agent.get(`${BASE}/authorize`).query(query).expect(200);
            const res = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                _csrf: csrfOf(page.text), action: 'login', username: USER.username, password: 'wrong-password'
            }));
            expect(res.status).toBe(401);
            expect(res.text).toContain('Invalid username or password');
        });

        it('rejects a login form without the anti-CSRF token', async () => {
            const query = Object.assign({}, base, { client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri });
            const res = await request(app).post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                action: 'login', username: USER.username, password: USER.password
            }));
            expect(res.status).toBe(200);
            expect(res.text).toContain('Your session has expired');
            expect(res.headers['set-cookie'].some((x) => x.startsWith('oidc_session='))).toBe(false);
        });

        it('returns access_denied when the end-user denies consent', async () => {
            const agent = request.agent(app);
            const query = Object.assign({}, base, { client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri });
            const page = await agent.get(`${BASE}/authorize`).query(query);
            const consent = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                _csrf: csrfOf(page.text), action: 'login', username: USER.username, password: USER.password
            })).expect(200);
            const user = /name="user" value="([^"]+)"/.exec(consent.text)[1];
            const res = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                _csrf: csrfOf(consent.text), action: 'consent', decision: 'deny', user
            }));
            expect(locationParams(res).get('error')).toBe('access_denied');
        });
    });

    describe('authorization code flow with PKCE (public client)', () => {
        const agent = () => request.agent(app);
        let session;
        let tokens;
        let code;
        let verifier;
        const nonce = 'n-0S6_WzA2Mj';

        beforeAll(async () => {
            session = agent();
            const challenge = pkce();
            verifier = challenge.verifier;
            code = await authorize(session, {
                client_id: PUBLIC.clientId,
                redirect_uri: PUBLIC.redirectUri,
                response_type: 'code',
                scope: 'openid profile email',
                state: 'state-public',
                nonce,
                code_challenge: challenge.challenge,
                code_challenge_method: 'S256'
            });
        });

        it('rejects a wrong code_verifier', async () => {
            // a separate authorization: a failed exchange consumes the code
            const challenge = pkce();
            const otherCode = await authorize(session, {
                client_id: PUBLIC.clientId, redirect_uri: PUBLIC.redirectUri, response_type: 'code',
                scope: 'openid', state: 's2', code_challenge: challenge.challenge, code_challenge_method: 'S256'
            });
            const res = await request(app).post(`${BASE}/token`).type('form').send({
                grant_type: 'authorization_code', code: otherCode, redirect_uri: PUBLIC.redirectUri,
                client_id: PUBLIC.clientId, code_verifier: pkce().verifier
            });
            expect(res.status).toBe(400);
            expect(res.body.error).toBe('invalid_grant');
        });

        it('exchanges the code for tokens', async () => {
            const res = await request(app).post(`${BASE}/token`).type('form').send({
                grant_type: 'authorization_code', code, redirect_uri: PUBLIC.redirectUri,
                client_id: PUBLIC.clientId, code_verifier: verifier
            });
            expect(res.status).toBe(200);
            expect(res.headers['cache-control']).toBe('no-store');
            expect(res.body.token_type).toBe('Bearer');
            expect(res.body.access_token).toBeTruthy();
            expect(res.body.refresh_token).toBeTruthy();
            expect(res.body.id_token).toBeTruthy();
            expect(res.body.expires_in).toBe(3600);
            expect(res.body.scope).toBe('openid profile email');
            tokens = res.body;
        });

        it('issues a valid ID token', async () => {
            const jwks = (await request(app).get(`${BASE}/.well-known/jwks.json`)).body;
            const { payload, protectedHeader } = await jose.jwtVerify(tokens.id_token, jose.createLocalJWKSet(jwks), {
                issuer: ISSUER,
                audience: PUBLIC.clientId,
                algorithms: [ 'RS256' ]
            });
            expect(protectedHeader.kid).toBe(jwks.keys[0].kid);
            expect(payload.nonce).toBe(nonce);
            expect(payload.sub).toBeTruthy();
            expect(typeof payload.auth_time).toBe('number');
            expect(payload.exp).toBeGreaterThan(payload.iat);
            const digest = crypto.createHash('sha256').update(tokens.access_token).digest();
            expect(payload.at_hash).toBe(digest.subarray(0, 16).toString('base64url'));
        });

        it('returns the claims of the granted scope at the userinfo endpoint', async () => {
            const res = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${tokens.access_token}`).expect(200);
            const { payload } = { payload: jose.decodeJwt(tokens.id_token) };
            expect(res.body.sub).toBe(payload.sub);
            expect(res.body.given_name).toBe('Alice');
            expect(res.body.family_name).toBe('Example');
            expect(res.body.name).toBe('Alice Example');
            expect(res.body.preferred_username).toBe('alice');
            expect(res.body.email).toBe('alice@example.com');
            expect(res.body.email_verified).toBe(true);
        });

        it('accepts the access token in a POST body', async () => {
            const res = await request(app).post(`${BASE}/userinfo`).type('form').send({ access_token: tokens.access_token }).expect(200);
            expect(res.body.sub).toBeTruthy();
        });

        it('authenticates OData requests with the access token', async () => {
            const res = await request(app).get('/api/Users/Me').set('Authorization', `Bearer ${tokens.access_token}`).expect(200);
            expect(res.body.name).toBe('alice');
        });

        it('rejects a code which has already been used and revokes its tokens', async () => {
            const res = await request(app).post(`${BASE}/token`).type('form').send({
                grant_type: 'authorization_code', code, redirect_uri: PUBLIC.redirectUri,
                client_id: PUBLIC.clientId, code_verifier: verifier
            });
            expect(res.status).toBe(400);
            expect(res.body.error).toBe('invalid_grant');
            const userinfo = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${tokens.access_token}`);
            expect(userinfo.status).toBe(401);
            const refresh = await request(app).post(`${BASE}/token`).type('form').send({
                grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: PUBLIC.clientId
            });
            expect(refresh.body.error).toBe('invalid_grant');
        });

        it('skips login and consent for a returning end-user', async () => {
            const challenge = pkce();
            const nextCode = await authorize(session, {
                client_id: PUBLIC.clientId, redirect_uri: PUBLIC.redirectUri, response_type: 'code',
                scope: 'openid profile', state: 'again', prompt: 'none',
                code_challenge: challenge.challenge, code_challenge_method: 'S256'
            }, { login: false, consent: false });
            expect(nextCode).toBeTruthy();
        });
    });

    describe('confidential client', () => {
        let session;
        let tokens;

        beforeAll(async () => {
            session = request.agent(app);
        });

        async function newCode(scope) {
            return authorize(session, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, response_type: 'code',
                scope: scope || 'openid profile email', state: 'conf'
            });
        }

        it('rejects a wrong client secret', async () => {
            const code = await newCode();
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, 'wrong-secret'))
                .send({ grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri });
            expect(res.status).toBe(401);
            expect(res.body.error).toBe('invalid_client');
            expect(res.headers['www-authenticate']).toMatch(/^Basic/);
        });

        it('rejects an authentication method other than the registered one', async () => {
            const code = await newCode();
            const res = await request(app).post(`${BASE}/token`).type('form').send({
                grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri,
                client_id: CONFIDENTIAL.clientId, client_secret: CONFIDENTIAL.clientSecret
            });
            expect(res.status).toBe(401);
            expect(res.body.error).toBe('invalid_client');
        });

        it('rejects a mismatching redirect_uri', async () => {
            const code = await newCode();
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'authorization_code', code, redirect_uri: 'http://localhost:8080/other' });
            expect(res.body.error).toBe('invalid_grant');
        });

        it('rejects unsupported grant types', async () => {
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'password', username: 'alice', password: 'x' });
            expect(res.body.error).toBe('unsupported_grant_type');
        });

        it('exchanges a code with client_secret_basic', async () => {
            const code = await newCode();
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri });
            expect(res.status).toBe(200);
            expect(res.body.id_token).toBeTruthy();
            expect(jose.decodeJwt(res.body.id_token).aud).toBe(CONFIDENTIAL.clientId);
            tokens = res.body;
        });

        it('rotates refresh tokens and narrows the scope on request', async () => {
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'openid email' });
            expect(res.status).toBe(200);
            expect(res.body.scope).toBe('openid email');
            expect(res.body.refresh_token).not.toBe(tokens.refresh_token);
            const idToken = jose.decodeJwt(res.body.id_token);
            expect(idToken.auth_time).toBe(jose.decodeJwt(tokens.id_token).auth_time);
            const userinfo = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${res.body.access_token}`).expect(200);
            expect(userinfo.body.email).toBe('alice@example.com');
            expect(userinfo.body.given_name).toBeUndefined();
            const previous = tokens;
            tokens = res.body;
            // a rotated refresh token cannot be used again
            const replay = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'refresh_token', refresh_token: previous.refresh_token });
            expect(replay.body.error).toBe('invalid_grant');
            // ... and its reuse revokes the whole grant
            const after = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${tokens.access_token}`);
            expect(after.status).toBe(401);
        });

        it('introspects and revokes tokens', async () => {
            const code = await newCode();
            const issued = (await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri })
                .expect(200)).body;
            const introspect = (token) => request(app).post(`${BASE}/introspect`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ token });
            let res = await introspect(issued.access_token).expect(200);
            expect(res.body.active).toBe(true);
            expect(res.body.client_id).toBe(CONFIDENTIAL.clientId);
            expect(res.body.username).toBe('alice');
            expect(res.body.token_type).toBe('Bearer');
            // public clients may not introspect
            const denied = await request(app).post(`${BASE}/introspect`).type('form')
                .send({ token: issued.access_token, client_id: PUBLIC.clientId });
            expect(denied.status).toBe(401);
            // revoking the refresh token revokes the access tokens of the grant
            await request(app).post(`${BASE}/revoke`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ token: issued.refresh_token, token_type_hint: 'refresh_token' })
                .expect(200);
            res = await introspect(issued.access_token).expect(200);
            expect(res.body).toEqual({ active: false });
            res = await introspect(issued.refresh_token).expect(200);
            expect(res.body).toEqual({ active: false });
            // unknown tokens are not an error
            await request(app).post(`${BASE}/revoke`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ token: 'unknown' })
                .expect(200);
        });
    });

    describe('client scopes', () => {
        const exchange = async (code) => (await request(app).post(`${BASE}/token`).type('form')
            .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
            .send({ grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri })
            .expect(200)).body;
        const confidentialQuery = (extra) => Object.assign({
            client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, response_type: 'code', state: 'scopes'
        }, extra);
        let context;

        beforeAll(() => {
            context = app.get('ExpressDataApplication').createContext();
        });

        afterAll(async () => {
            await new Promise((resolve) => context.finalize(() => resolve()));
        });

        it('uses GUID primary keys for scopes', async () => {
            const model = context.model('OAuthScope');
            expect(model.getAttribute('id').type).toBe('Guid');
            expect(model.getAttribute('name').size).toBe(512);
            const items = await model.select('id', 'name').silent().getAllItems();
            expect(items.length).toBeGreaterThanOrEqual(5);
            for (const item of items) {
                expect(item.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
            }
        });

        it('associates clients with default and optional scopes', async () => {
            const client = await context.model('OAuthClient').where('clientId').equal(PUBLIC.clientId).silent().getTypedItem();
            expect((await client.getDefaultScopes()).map((x) => x.name)).toEqual([ 'openid', 'profile' ]);
            expect((await client.getAllowedScopes()).map((x) => x.name)).toEqual([ 'openid', 'profile', 'email' ]);
        });

        it('grants the default scopes when the scope parameter is missing', async () => {
            const code = await authorize(request.agent(app), confidentialQuery());
            const tokens = await exchange(code);
            expect(tokens.scope).toBe('email openid profile');
            expect(tokens.id_token).toBeTruthy();
        });

        it('does not grant scopes which are not assigned to the client', async () => {
            const code = await authorize(request.agent(app), confidentialQuery({ scope: 'openid api:read unknown' }));
            expect((await exchange(code)).scope).toBe('openid');
        });

        it('ignores disabled scopes', async () => {
            const scopes = context.model('OAuthScope');
            const email = await scopes.where('name').equal('email').silent().getItem();
            await scopes.silent().save({ id: email.id, enabled: false });
            try {
                const code = await authorize(request.agent(app), confidentialQuery({ scope: 'openid profile email' }));
                expect((await exchange(code)).scope).toBe('openid profile');
                const metadata = await request(app).get(`${BASE}/.well-known/openid-configuration`).expect(200);
                expect(metadata.body.scopes_supported).not.toContain('email');
            } finally {
                await scopes.silent().save({ id: email.id, enabled: true });
            }
        });

        it('describes the requested scopes on the consent page', async () => {
            const agent = request.agent(app);
            const query = confidentialQuery({ scope: 'openid email', prompt: 'consent' });
            const page = await agent.get(`${BASE}/authorize`).query(query).expect(200);
            const consent = await agent.post(`${BASE}/authorize`).type('form').send(Object.assign({}, query, {
                _csrf: csrfOf(page.text), action: 'login', username: USER.username, password: USER.password
            })).expect(200);
            expect(consent.text).toContain('Read your e-mail address');
            expect(consent.text).toContain('Sign you in and know who you are');
        });
    });

    describe('client credentials grant', () => {
        const serviceToken = (body) => request(app).post(`${BASE}/token`).type('form')
            .set('Authorization', basic(SERVICE.clientId, SERVICE.clientSecret))
            .send(Object.assign({ grant_type: 'client_credentials' }, body));

        it('is advertised in the provider metadata', async () => {
            const res = await request(app).get(`${BASE}/.well-known/openid-configuration`).expect(200);
            expect(res.body.grant_types_supported).toContain('client_credentials');
        });

        it('issues an access token with the default scopes of the client', async () => {
            const res = await serviceToken();
            expect(res.status).toBe(200);
            expect(res.headers['cache-control']).toBe('no-store');
            expect(res.body.token_type).toBe('Bearer');
            expect(res.body.access_token).toBeTruthy();
            expect(res.body.expires_in).toBe(3600);
            expect(res.body.scope).toBe('api:read');
            // RFC 6749 4.4.3: no refresh token; no end-user, so no ID token
            expect(res.body.refresh_token).toBeUndefined();
            expect(res.body.id_token).toBeUndefined();
        });

        it('grants optional scopes on request', async () => {
            const res = await serviceToken({ scope: 'api:read api:write' }).expect(200);
            expect(res.body.scope).toBe('api:read api:write');
            const optionalOnly = await serviceToken({ scope: 'api:write' }).expect(200);
            expect(optionalOnly.body.scope).toBe('api:write');
        });

        it('rejects scope values the client is not registered for', async () => {
            for (const scope of [ 'api:admin', 'openid', 'api:read profile' ]) {
                const res = await serviceToken({ scope });
                expect(res.status).toBe(400);
                expect(res.body.error).toBe('invalid_scope');
            }
        });

        it('rejects a wrong client secret', async () => {
            const res = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(SERVICE.clientId, 'wrong-secret'))
                .send({ grant_type: 'client_credentials' });
            expect(res.status).toBe(401);
            expect(res.body.error).toBe('invalid_client');
        });

        it('rejects clients which are not registered for the grant', async () => {
            const confidential = await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'client_credentials' });
            expect(confidential.status).toBe(400);
            expect(confidential.body.error).toBe('unauthorized_client');
            const publicClient = await request(app).post(`${BASE}/token`).type('form')
                .send({ grant_type: 'client_credentials', client_id: PUBLIC.clientId });
            expect(publicClient.status).toBe(400);
            expect(publicClient.body.error).toBe('unauthorized_client');
        });

        it('cannot use the authorization endpoint', async () => {
            const res = await request(app).get(`${BASE}/authorize`).query({
                client_id: SERVICE.clientId, redirect_uri: CONFIDENTIAL.redirectUri,
                response_type: 'code', scope: 'openid', state: 'service'
            });
            expect(res.status).toBe(400);
            expect(res.headers.location).toBeUndefined();
        });

        it('introspects a client token without end-user claims', async () => {
            const issued = (await serviceToken().expect(200)).body;
            const res = await request(app).post(`${BASE}/introspect`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ token: issued.access_token })
                .expect(200);
            expect(res.body.active).toBe(true);
            expect(res.body.client_id).toBe(SERVICE.clientId);
            expect(res.body.scope).toBe('api:read');
            expect(res.body.token_type).toBe('Bearer');
            expect(res.body.sub).toBeUndefined();
            expect(res.body.username).toBeUndefined();
        });

        it('does not accept a client token at the userinfo endpoint', async () => {
            const issued = (await serviceToken().expect(200)).body;
            const res = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${issued.access_token}`);
            expect(res.status).toBe(403);
            expect(res.body.error).toBe('insufficient_scope');
        });

        it('treats a client token as anonymous at the OData service', async () => {
            const issued = (await serviceToken().expect(200)).body;
            const res = await request(app).get('/api/OAuthClients').set('Accept', 'application/json')
                .set('Authorization', `Bearer ${issued.access_token}`).expect(200);
            expect(res.body.value).toEqual([]);
        });

        it('revokes a client token', async () => {
            const issued = (await serviceToken().expect(200)).body;
            await request(app).post(`${BASE}/revoke`).type('form')
                .set('Authorization', basic(SERVICE.clientId, SERVICE.clientSecret))
                .send({ token: issued.access_token })
                .expect(200);
            const res = await request(app).post(`${BASE}/introspect`).type('form')
                .set('Authorization', basic(SERVICE.clientId, SERVICE.clientSecret))
                .send({ token: issued.access_token })
                .expect(200);
            expect(res.body).toEqual({ active: false });
        });

        it('rejects a public client registered for the grant', async () => {
            const context = app.get('ExpressDataApplication').createContext();
            try {
                await expect(context.model('OAuthClient').silent().save({
                    clientId: 'test-invalid-public-service', name: 'Invalid', grantTypes: [ 'client_credentials' ],
                    tokenEndpointAuthMethod: 'none', scope: 'api:read'
                })).rejects.toThrow(/cannot use the client_credentials grant/);
            } finally {
                await new Promise((resolve) => context.finalize(() => resolve()));
            }
        });
    });

    describe('OData service privileges', () => {
        let tokens;

        beforeAll(async () => {
            const session = request.agent(app);
            const code = await authorize(session, {
                client_id: CONFIDENTIAL.clientId, redirect_uri: CONFIDENTIAL.redirectUri, response_type: 'code',
                scope: 'openid', state: 'odata'
            });
            tokens = (await request(app).post(`${BASE}/token`).type('form')
                .set('Authorization', basic(CONFIDENTIAL.clientId, CONFIDENTIAL.clientSecret))
                .send({ grant_type: 'authorization_code', code, redirect_uri: CONFIDENTIAL.redirectUri })
                .expect(200)).body;
        });

        it('does not expose clients to end-users or anonymous requests', async () => {
            // read privileges are applied as filters: an unauthorized read returns an empty set
            const anonymous = await request(app).get('/api/OAuthClients').set('Accept', 'application/json').expect(200);
            expect(anonymous.body.value).toEqual([]);
            const user = await request(app).get('/api/OAuthClients').set('Accept', 'application/json')
                .set('Authorization', `Bearer ${tokens.access_token}`).expect(200);
            expect(user.body.value).toEqual([]);
            // token models are hidden from the OData service
            await request(app).get('/api/OAuthAccessTokens').set('Authorization', `Bearer ${tokens.access_token}`).expect(404);
        });

        it('lets the end-user withdraw consent, which revokes the tokens of the client', async () => {
            const auth = { Authorization: `Bearer ${tokens.access_token}` };
            const list = await request(app).get('/api/OAuthConsents').set(auth).expect(200);
            const consents = list.body.value;
            expect(consents.length).toBeGreaterThanOrEqual(1);
            // the end-user can see own consents only
            const anonymous = await request(app).get('/api/OAuthConsents').expect(200);
            expect(anonymous.body.value).toEqual([]);
            for (const consent of consents) {
                await request(app).delete(`/api/OAuthConsents/${consent.id}`).set(auth).expect((res) => {
                    expect([ 200, 204 ]).toContain(res.status);
                });
            }
            const after = await request(app).get(`${BASE}/userinfo`).set('Authorization', `Bearer ${tokens.access_token}`);
            expect(after.status).toBe(401);
        });
    });

    describe('schema loader', () => {
        it('publishes the OAuth models of the loader through the OData service', async () => {
            const res = await request(app).get('/api/$metadata').expect(200);
            for (const entitySet of [ 'OAuthClients', 'OAuthUsers', 'OAuthConsents' ]) {
                expect(res.text).toContain(`EntitySet Name="${entitySet}"`);
            }
        });
    });

    describe('token identifiers', () => {
        const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

        it('uses GUID primary keys for codes and tokens', async () => {
            const context = app.get('ExpressDataApplication').createContext();
            try {
                for (const modelName of [ 'OAuthAuthorizationCode', 'OAuthAccessToken', 'OAuthRefreshToken' ]) {
                    const model = context.model(modelName);
                    expect(model.getPrimaryKey()).toBe('id');
                    expect(model.getAttribute('id').type).toBe('Guid');
                    // the flows above have issued codes and tokens of every kind
                    const items = await model.select('id').silent().getAllItems();
                    expect(items.length).toBeGreaterThan(0);
                    for (const item of items) {
                        expect(item.id).toMatch(GUID);
                    }
                    expect(new Set(items.map((x) => x.id)).size).toBe(items.length);
                }
            } finally {
                await new Promise((resolve) => context.finalize(() => resolve()));
            }
        });
    });

    describe('userinfo endpoint', () => {
        it('challenges requests without a token', async () => {
            const res = await request(app).get(`${BASE}/userinfo`);
            expect(res.status).toBe(401);
            expect(res.headers['www-authenticate']).toMatch(/^Bearer realm="/);
            expect(res.headers['www-authenticate']).not.toMatch(/error=/);
        });

        it('rejects an invalid token', async () => {
            const res = await request(app).get(`${BASE}/userinfo`).set('Authorization', 'Bearer invalid');
            expect(res.status).toBe(401);
            expect(res.body.error).toBe('invalid_token');
            expect(res.headers['www-authenticate']).toMatch(/error="invalid_token"/);
        });
    });
});
