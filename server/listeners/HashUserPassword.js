import { hashSecret, isHashedSecret } from '../oidc/crypto';

/**
 * Hashes UserCredential.userPassword with scrypt before it is stored.
 * Values that are already hashed ({scrypt}...) are stored as they are.
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function beforeSave(event, callback) {
    const target = event.target;
    if (target == null || !Object.prototype.hasOwnProperty.call(target, 'userPassword')) {
        return callback();
    }
    if (target.userPassword == null || isHashedSecret(target.userPassword)) {
        return callback();
    }
    return hashSecret(target.userPassword).then((hash) => {
        target.userPassword = hash;
        return callback();
    }).catch((err) => {
        return callback(err);
    });
}

/**
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function afterSave(event, callback) {
    return callback();
}

export {
    beforeSave,
    afterSave
}
