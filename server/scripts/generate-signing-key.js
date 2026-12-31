import fs from 'fs';
import path from 'path';
import minimist from 'minimist';
import { generateKeyPair, exportJWK, calculateJwkThumbprint } from 'jose';
import { getOidcSettings } from '../oidc/settings';

/**
 * Generates a new RSA signing key (JWK Set) at the path configured at settings/oidc/keys/path
 * (or OIDC_KEY_PATH), without starting the application server.
 * Use --force to overwrite an existing key file.
 */
async function main() {
    const args = minimist(process.argv.slice(2));
    // a minimal application-like object is enough to read settings/oidc from app.json
    const configPath = path.resolve(process.cwd(), 'server/config/app.json');
    const configuration = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    const app = {
        getConfiguration() {
            return {
                getSourceAt(key) {
                    return key.split('/').reduce((value, part) => (value == null ? value : value[part]), configuration);
                }
            };
        }
    };
    const settings = getOidcSettings(app);
    const keyPath = settings.keys.path;
    const alg = settings.keys.alg;
    if (fs.existsSync(keyPath) && !args.force) {
        // eslint-disable-next-line no-console
        console.error(`A signing key already exists at ${keyPath}. Use --force to overwrite it.`);
        process.exitCode = 1;
        return;
    }
    const { privateKey } = await generateKeyPair(alg, {
        modulusLength: settings.keys.modulusLength,
        extractable: true
    });
    const jwk = await exportJWK(privateKey);
    jwk.kid = await calculateJwkThumbprint(jwk, 'sha256');
    jwk.alg = alg;
    jwk.use = 'sig';
    const keySet = { keys: [ jwk ] };
    fs.mkdirSync(path.dirname(keyPath), { recursive: true });
    // the private key file must be readable only by the owner
    fs.writeFileSync(keyPath, JSON.stringify(keySet, null, 2), { encoding: 'utf8', mode: 0o600 });
    // eslint-disable-next-line no-console
    console.log(`A new ${alg} signing key has been generated at ${keyPath}`);
}

main().catch((err) => {
    // eslint-disable-next-line no-console
    console.error(err);
    process.exitCode = 1;
});
