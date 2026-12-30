import path from 'path';
import {FileSchemaLoaderStrategy} from '@themost/data';

/**
 * The directory which contains the schemas, classes and listeners of the OAuth models
 */
const SCHEMA_ROOT = __dirname;
const resolvedProperty = Symbol('resolved');

/**
 * Resolves a module path of a schema (e.g. "./listeners/ValidateOAuthClient") against the schema root,
 * so that it can be loaded by any application regardless of its execution path
 * @param {string} modulePath
 * @returns {string}
 */
function resolveModulePath(modulePath) {
    if (typeof modulePath === 'string' && /^\.\.?\//.test(modulePath)) {
        return path.resolve(SCHEMA_ROOT, modulePath);
    }
    return modulePath;
}

/**
 * A @themost/data schema loader which provides the OAuth 2.0 / OpenID Connect models
 * (OAuthClient, OAuthUser, OAuthAuthorizationCode, OAuthAccessToken, OAuthRefreshToken, OAuthConsent)
 * to an application. Register it in the application configuration:
 *
 *     "settings": {
 *         "schema": {
 *             "loaders": [
 *                 { "loaderType": "./oidc/OAuthSchemaLoader#OAuthSchemaLoader" }
 *             ]
 *         }
 *     }
 *
 * Models of the application (config/models) take precedence, so an application may override any of them.
 * OAuthUser inherits the User model of the application.
 */
class OAuthSchemaLoader extends FileSchemaLoaderStrategy {
    /**
     * @param {import('@themost/common').ConfigurationBase} config
     */
    constructor(config) {
        super(config);
        this.setModelPath(path.resolve(SCHEMA_ROOT, 'config', 'models'));
    }

    /**
     * Gets a model definition and resolves its class path and listener types against the schema root
     * @param {string} name
     * @returns {*}
     */
    getModelDefinition(name) {
        const model = super.getModelDefinition(name);
        if (model == null || model[resolvedProperty]) {
            return model;
        }
        if (model.classPath) {
            model.classPath = resolveModulePath(model.classPath);
        }
        if (Array.isArray(model.eventListeners)) {
            model.eventListeners.forEach((listener) => {
                listener.type = resolveModulePath(listener.type);
            });
        }
        Object.defineProperty(model, resolvedProperty, { value: true, enumerable: false });
        return model;
    }
}

export {
    OAuthSchemaLoader
};
