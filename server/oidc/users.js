import { hashSecret, verifySecret } from './crypto';

let dummyHash = null;

/**
 * An end-user of the provider (OAuthUser model). OAuthUser inherits the User model of the host
 * application and uses its class, so it is described here by its attributes only.
 * @typedef {Object} OAuthUser
 * @property {number} id
 * @property {string} name
 * @property {boolean} enabled
 * @property {number} logonCount
 * @property {string} image
 * @property {string} subject - OpenID Connect subject identifier (sub)
 * @property {string} givenName
 * @property {string} familyName
 * @property {string} middleName
 * @property {string} email
 * @property {boolean} emailVerified
 * @property {string} locale
 */

/**
 * Finds an enabled end-user (OAuthUser) by identifier.
 * Runs in silent mode because it is called by the authorization server on behalf of a client
 * (e.g. while issuing tokens), where no interactive user context exists.
 * @param {import('@themost/data').DataContext} context
 * @param {number} id
 * @returns {Promise<OAuthUser|null>}
 */
async function findUser(context, id) {
    if (id == null) {
        return null;
    }
    const user = await context.model('OAuthUser')
        .where('id').equal(id)
        .silent()
        .getTypedItem();
    if (user == null || user.enabled === false) {
        return null;
    }
    return user;
}

/**
 * Validates end-user credentials (username and password).
 * Only users which are also OAuthUser can sign in at the provider, since every end-user needs a subject identifier.
 * @param {import('@themost/data').DataContext} context
 * @param {string} username
 * @param {string} password
 * @returns {Promise<OAuthUser|null>}
 */
async function authenticateUser(context, username, password) {
    if (dummyHash == null) {
        dummyHash = await hashSecret('not-a-real-password');
    }
    if (typeof username !== 'string' || typeof password !== 'string' || username.length === 0 || password.length === 0) {
        return null;
    }
    // silent: credentials are validated by the authorization server before the end-user is known
    const user = await context.model('OAuthUser')
        .where('name').equal(username)
        .silent()
        .getTypedItem();
    const credential = user ? await context.model('UserCredential')
        .where('id').equal(user.id)
        .silent()
        .getItem() : null;
    if (user == null || credential == null) {
        // spend the same amount of time as a real verification to avoid user enumeration by timing
        await verifySecret(password, dummyHash);
        return null;
    }
    const valid = await verifySecret(password, credential.userPassword);
    if (!valid || user.enabled === false || credential.userActivated === false) {
        return null;
    }
    // silent: the authorization server records the logon of the authenticated user
    await context.model('User').silent().save({
        id: user.id,
        lastLogon: new Date(),
        logonCount: (user.logonCount || 0) + 1
    });
    return user;
}

/**
 * Returns the user claims released for the given scope values
 * (OpenID Connect Core 5.1 and 5.4). Empty claims are omitted.
 * @param {OAuthUser} user
 * @param {Array<string>} scopes
 * @returns {Object}
 */
function getUserClaims(user, scopes) {
    const claims = {
        sub: user.subject
    };
    if (scopes.indexOf('profile') >= 0) {
        const fullName = [ user.givenName, user.middleName, user.familyName ].filter((x) => x).join(' ');
        Object.assign(claims, {
            name: fullName || user.name,
            given_name: user.givenName,
            family_name: user.familyName,
            middle_name: user.middleName,
            preferred_username: user.name,
            picture: user.image,
            locale: user.locale
        });
    }
    if (scopes.indexOf('email') >= 0 && user.email) {
        Object.assign(claims, {
            email: user.email,
            email_verified: !!user.emailVerified
        });
    }
    Object.keys(claims).forEach((key) => {
        if (claims[key] == null || claims[key] === '') {
            delete claims[key];
        }
    });
    return claims;
}

export {
    findUser,
    authenticateUser,
    getUserClaims
};
