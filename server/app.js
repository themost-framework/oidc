
import express from 'express';
import path from 'path';
import Twig from 'twig';
import cookieParser from 'cookie-parser';
import {ExpressDataApplication, serviceRouter, dateReviver, setContext} from '@themost/express';
import {indexRouter} from './routes/index';
import {oidcRouter} from './routes/oidc';
import {bearerAuthentication} from './oidc/bearer';
import {getOidcSettings, getIssuerPath} from './oidc/settings';
import {TraceUtils} from '@themost/common';

/**
 * @returns {import('express').Application}
 */
function getApplication() {
  /**
   * Initialize express application
   * @type {import('express').Application}
   */
  const app = express();

  app.engine('twig', Twig.__express);
// view engine setup
  app.set('view engine', 'twig');
  app.set('views', path.join(__dirname, 'views'));
// escape every variable rendered by views (login and consent pages echo request parameters)
  app.set('twig options', { autoescape: true });
  app.disable('x-powered-by');

  app.use(express.json({
    reviver: dateReviver
  }));
  app.use(express.urlencoded({ extended: false }));

// @themost/data application setup
  const dataApplication = new ExpressDataApplication(path.resolve(__dirname, 'config'));
// allow overriding the SQLite database file e.g. for tests
  if (process.env.SQLITE_DATABASE) {
    const adapters = dataApplication.getConfiguration().getSourceAt('adapters') || [];
    const defaultAdapter = adapters.find((x) => x.default);
    if (defaultAdapter) {
      defaultAdapter.options = Object.assign({}, defaultAdapter.options, { database: process.env.SQLITE_DATABASE });
    }
  }
// hold data application
  app.set('ExpressDataApplication', dataApplication);
// validate OpenID provider settings at startup
  const oidcSettings = getOidcSettings(dataApplication);

  Object.assign(app, {
    getDataApplication: () => dataApplication,
  });

// signed cookies (end-user session and anti-CSRF token) use the application key
  app.use(cookieParser(dataApplication.getConfiguration().getSourceAt('settings/crypto/key')));

// use data middleware (register req.context)
  app.use(setContext(dataApplication));

// use static content
  app.use(express.static(path.join(process.cwd(), 'public')));

// OpenID provider endpoints, mounted at the path of the issuer identifier
  app.use(getIssuerPath(oidcSettings), oidcRouter());
  app.use('/', indexRouter());
// OData service; requests with an access token issued by this provider run as the end-user
  app.use('/api/', bearerAuthentication(), serviceRouter);

  /**
   *
   * @returns {import('express').ErrorRequestHandler}
   */
  function errorHandler() {
    return (err, req, res, next) => {
      const status = err.status || err.statusCode || 500;
      if (status >= 500) {
        TraceUtils.error(err);
      }
      if (res.headersSent) {
        return next(err);
      }
      res.status(status);
      if (req.accepts([ 'html', 'json' ]) === 'json') {
        return res.json({
          message: status >= 500 ? 'Internal Server Error' : err.message
        });
      }
      try {
        res.render('error', { message: status >= 500 ? 'Internal Server Error' : err.message });
      } catch (e) {
        TraceUtils.error(e);
      }
    }
  }

// error handler
  app.use(errorHandler());
  return app;
}

export { getApplication };
