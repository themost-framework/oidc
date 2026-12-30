import express from 'express';
import { getOidcSettings } from '../oidc/settings';

function indexRouter() {
    const router = express.Router();
    /* GET home page. */
    router.get('/', (req, res) => {
      const settings = getOidcSettings(req.context.getApplication());
      res.render('index', {
        title: 'OpenID Connect provider',
        discovery: `${settings.issuer}/.well-known/openid-configuration`
      });
    });
    return router;
}

export { indexRouter };
