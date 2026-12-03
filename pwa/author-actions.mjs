// Pure person-action decisions for the @handle / author menu on Boards.
// General UX rule: content actions (Reply, Edit, Delete, Hide) live on the
// content item; person actions (DM, Private response, Make/Revoke mod,
// Mute/Unmute) live on the person's @handle menu. Introductions happen in Messages.

export const PersonActionKind = Object.freeze({
  DirectMessage: 'direct_message',
  PrivateResponse: 'private_response',
  GrantModerator: 'grant_moderator',
  RevokeModerator: 'revoke_moderator',
  MutePersona: 'mute_persona',
  UnmutePersona: 'unmute_persona',
});

export function isSelfAuthor({ author, actor, postOwn = false }) {
  if (postOwn) return true;
  if (!author) return false;
  if (author.own) return true;
  if (actor?.persona_pk_hash && author.persona_pk_hash === actor.persona_pk_hash) return true;
  return false;
}

export function availablePersonActions({
  author,
  actor,
  memberRole,
  moderatorHashes = new Set(),
  hasPost = false,
  postOwn = false,
  peerKnown = false,
}) {
  if (isSelfAuthor({ author, actor, postOwn })) return [];

  const actions = [];

  if (hasPost) {
    actions.push(PersonActionKind.PrivateResponse);
  }
  if (author?.status === 'active' && peerKnown) {
    actions.push(PersonActionKind.DirectMessage);
  }

  const authorActionable = Boolean(author && (author.status === 'active' || author.status === 'muted'));
  if (!authorActionable) return actions;

  const targetIsMod = moderatorHashes.has(author.persona_pk_hash);
  if (memberRole === 'admin') {
    if (author.status === 'active') {
      actions.push(targetIsMod ? PersonActionKind.RevokeModerator : PersonActionKind.GrantModerator);
    }
    actions.push(author.status === 'active' ? PersonActionKind.MutePersona : PersonActionKind.UnmutePersona);
    return actions;
  }

  const actorIsActiveMod = Boolean(
    actor?.status === 'active'
    && actor.active_in_epoch
    && moderatorHashes.has(actor.persona_pk_hash),
  );
  if (actorIsActiveMod && !targetIsMod) {
    actions.push(author.status === 'active' ? PersonActionKind.MutePersona : PersonActionKind.UnmutePersona);
  }

  return actions;
}
