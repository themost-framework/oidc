import express from 'express';
import cors from 'cors';
import { discoveryRouter } from './discovery';
import { authorizeRouter } from './authorize';
import { tokenRouter } from './token';
import { userinfoRouter } from './userinfo';
import { revocationRouters } from './revocation';
import { oauthErrorHandler } from '../oidc/errors';
import { clearSession } from '../oidc/session';
import { getOidcSettings } from '../oidc/settings';

/**
 * The OpenID provider endpoints, mounted at the path of the issuer URL
 * @returns {import('express').Router}
 */
function oidcRouter() {
    const router = express.Router();
    // endpoints called by browser-based clients (no cookies) may be used cross-origin
    const allowCors = cors({ origin: '*', methods: [ 'GET', 'POST' ], credentials: false });
    const { revoke, introspect } = revocationRouters();

    router.use('/.well-known', allowCors, discoveryRouter());
    router.use('/authorize', authorizeRouter());
    router.use('/token', allowCors, tokenRouter());
    router.use('/userinfo', allowCors, userinfoRouter());
    router.use('/revoke', allowCors, revoke);
    router.use('/introspect', introspect);
    router.use([ '/token', '/userinfo', '/revoke', '/introspect', '/.well-known' ], oauthErrorHandler());

    // ends the end-user session at the provider (not OpenID Connect RP-Initiated Logout)
    router.get('/logout', (req, res) => {
        clearSession(res, getOidcSettings(req.context.getApplication()));
        res.set('Cache-Control', 'no-store');
        return res.render('logout');
    });

    return router;
}

export {
    oidcRouter
};
