/* eslint-env jest */
const fs = require('fs');
const path = require('path');
const { DataApplication, DataCacheStrategy, SchemaLoaderStrategy } = require('@themost/data');
const { OAuthClient } = require('../server/oidc/models/OAuthClient');

const OAUTH_MODELS = [
    'OAuthClient', 'OAuthScope', 'OAuthUser', 'OAuthAuthorizationCode', 'OAuthAccessToken', 'OAuthRefreshToken', 'OAuthConsent'
];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Creates an application which knows nothing about the provider except its schema loader:
 * its own config/models contains only the framework models (User, Group, UserCredential, ...),
 * and its execution path is unrelated to the provider sources.
 * @returns {{root: string, app: DataApplication}}
 */
function createHostApplication() {
    const tmpRoot = path.resolve(__dirname, '..', '.tmp');
    fs.mkdirSync(tmpRoot, { recursive: true });
    const root = fs.mkdtempSync(path.join(tmpRoot, 'themost-oidc-host-'));
    const modelsDir = path.join(root, 'config', 'models');
    fs.mkdirSync(modelsDir, { recursive: true });
    const frameworkModels = path.resolve(__dirname, '..', 'server', 'config', 'models');
    for (const file of fs.readdirSync(frameworkModels).filter((x) => x.endsWith('.json'))) {
        const model = JSON.parse(fs.readFileSync(path.join(frameworkModels, file), 'utf8'));
        // the listeners and classes of the framework models belong to the provider project, not to this host
        delete model.eventListeners;
        delete model.classPath;
        fs.writeFileSync(path.join(modelsDir, file), JSON.stringify(model));
    }
    fs.writeFileSync(path.join(root, 'config', 'app.json'), JSON.stringify({
        settings: {
            schema: {
                loaders: [
                    { loaderType: `${path.resolve(__dirname, '..', 'server', 'oidc', 'OAuthSchemaLoader')}#OAuthSchemaLoader` }
                ]
            }
        },
        adapterTypes: [ { name: 'SQLite Data Adapter', invariantName: 'sqlite', type: '@themost/sqlite' } ],
        adapters: [
            { name: 'host', invariantName: 'sqlite', default: true, options: { database: path.join(root, 'host.db') } }
        ]
    }));
    // DataApplication expects the application root and reads root/config
    return { root, app: new DataApplication(root) };
}

describe('OAuthSchemaLoader', () => {
    let app;
    let context;

    beforeAll(() => {
        app = createHostApplication().app;
        context = app.createContext();
    });

    afterAll(async () => {
        await new Promise((resolve) => context.finalize(() => resolve()));
        await app.getConfiguration().getStrategy(DataCacheStrategy).finalize();
    });

    it('provides the OAuth models to an application which does not define them', () => {
        const schemaLoader = app.getConfiguration().getStrategy(SchemaLoaderStrategy);
        // the application itself has no OAuth model
        for (const name of OAUTH_MODELS) {
            expect(schemaLoader.readSync()).not.toContain(name);
        }
        // its schema loader lists them (e.g. for the OData service metadata)
        expect(schemaLoader.loaders.length).toBe(1);
        expect(schemaLoader.loaders[0].readSync().sort()).toEqual([ ...OAUTH_MODELS ].sort());
        for (const name of OAUTH_MODELS) {
            expect(context.model(name)).toBeTruthy();
        }
    });

    it('resolves model classes and listeners against the provider sources', () => {
        const model = context.model('OAuthClient');
        expect(model.getDataObjectType()).toBe(OAuthClient);
        expect(path.isAbsolute(model.classPath)).toBe(true);
        for (const listener of model.eventListeners) {
            expect(path.isAbsolute(listener.type)).toBe(true);
        }
    });

    it('lets the models of the application take precedence', () => {
        // User comes from the application; the loader does not define it
        expect(context.model('User').getAttribute('subject')).toBeFalsy();
    });

    it('extends the User model of the application with OAuthUser', async () => {
        const model = context.model('OAuthUser');
        expect(model.inherits).toBe('User');
        const alice = await model.where('name').equal('alice').silent().getItem();
        expect(alice).toBeTruthy();
        expect(alice.subject).toMatch(GUID);
        const user = await context.model('User').where('id').equal(alice.id).silent().getItem();
        expect(user.name).toBe('alice');
    });

    it('runs the listeners of the OAuth models', async () => {
        const client = {
            clientId: 'host-client', name: 'Host client', clientSecret: 'a-host-secret',
            redirectUris: [ 'https://host.example.com/callback' ]
        };
        await context.model('OAuthClient').silent().save(client);
        const saved = await context.model('OAuthClient').where('clientId').equal('host-client').silent().getTypedItem();
        expect(saved).toBeInstanceOf(OAuthClient);
        // ValidateOAuthClient hashes the secret
        expect(saved.clientSecret).toMatch(/^\{scrypt\}/);
        expect(await saved.verifySecret('a-host-secret')).toBe(true);
        await expect(context.model('OAuthClient').silent().save({
            clientId: 'host-invalid-client', name: 'Invalid', clientSecret: 'secret', redirectUris: [ 'not a url' ]
        })).rejects.toThrow(/Invalid redirect URI/);
    });

    it('creates the OAuth tables with GUID primary keys for tokens', async () => {
        for (const name of [ 'OAuthAuthorizationCode', 'OAuthAccessToken', 'OAuthRefreshToken' ]) {
            const model = context.model(name);
            expect(model.getAttribute('id').type).toBe('Guid');
            await expect(model.asQueryable().silent().count()).resolves.toBe(0);
        }
    });
});
