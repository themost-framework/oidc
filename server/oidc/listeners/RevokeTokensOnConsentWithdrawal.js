import { TokenService } from '../../services/TokenService';

/**
 * Loads the consent which is going to be removed (user and client are needed after removal)
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function beforeRemove(event, callback) {
    // silent: the consent has already passed the privilege check of the remove operation
    return event.model.where('id').equal(event.target.id).select('id', 'user', 'client').silent().getItem().then((consent) => {
        event.consent = consent;
        return callback();
    }).catch((err) => {
        return callback(err);
    });
}

/**
 * Revokes the tokens a user has granted to a client when the user withdraws consent
 * @param {import('@themost/data').DataEventArgs} event
 * @param {Function} callback
 */
function afterRemove(event, callback) {
    const consent = event.consent;
    if (consent == null) {
        return callback();
    }
    const context = event.model.context;
    const tokenService = context.getApplication().getService(TokenService);
    return tokenService.revokeUserClientTokens(context, consent.user, consent.client).then(() => {
        return callback();
    }).catch((err) => {
        return callback(err);
    });
}

export {
    beforeRemove,
    afterRemove
}
