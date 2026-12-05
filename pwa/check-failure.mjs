import { ApiError } from '../sdk/member.mjs';
import { VerificationError, VerificationFailure } from '../sdk/history.mjs';

// Why a membership check did not complete. Only the record classes mean this device
// rejected something it was shown; the rest say nothing about the community's integrity.
export const CheckFailure = Object.freeze({
  RecordConflict: 'record_conflict',
  RecordOlder: 'record_older',
  RecordInvalid: 'record_invalid',
  OutOfContact: 'out_of_contact',
  Refused: 'refused',
  Unexplained: 'unexplained',
});

export const StatusTone = Object.freeze({
  Neutral: 'neutral',
  Standing: 'standing',
  Alarm: 'alarm',
});

function isTransportFailure(error) {
  // fetch() rejects with a TypeError when no response arrives at all.
  if (error instanceof TypeError) return true;
  return error instanceof ApiError && (error.status === 0 || error.status >= 500);
}

export function classifyCheckFailure(error) {
  if (error instanceof VerificationError) {
    switch (error.failure) {
      case VerificationFailure.Conflicting: return CheckFailure.RecordConflict;
      case VerificationFailure.Older: return CheckFailure.RecordOlder;
      case VerificationFailure.Invalid: return CheckFailure.RecordInvalid;
    }
  }
  if (isTransportFailure(error)) return CheckFailure.OutOfContact;
  if (error instanceof ApiError) return CheckFailure.Refused;
  return CheckFailure.Unexplained;
}

function clock(time) {
  return String(time.getHours()).padStart(2, '0') + ':' + String(time.getMinutes()).padStart(2, '0');
}

// Pure: what the member is told. `lastVerified` is a Date or undefined; never read the clock here.
export function describeCheckFailure(kind, error, lastVerified) {
  const since = lastVerified ? ' Last verified on this device at ' + clock(lastVerified) + '.' : '';
  switch (kind) {
    case CheckFailure.RecordConflict:
      return {
        status: 'Record conflict',
        tone: StatusTone.Alarm,
        text: 'The community’s service presented a membership record that conflicts with the one this device '
          + 'verified earlier. Two versions of one record should never exist. This device keeps the record it holds '
          + 'and did not accept the new one. This will not resolve itself.',
      };
    case CheckFailure.RecordOlder:
      return {
        status: 'Older record',
        tone: StatusTone.Neutral,
        text: 'The community’s service presented an older membership record than the one this device holds. '
          + 'This can follow a restore from backup or a server that has fallen behind. This device keeps its own '
          + 'record and will check again.' + since,
      };
    case CheckFailure.RecordInvalid:
      return {
        status: 'Record not verified',
        tone: StatusTone.Alarm,
        text: 'A membership record from the community’s service did not verify on this device ('
          + error.message + '). Nothing from it was accepted.',
      };
    case CheckFailure.OutOfContact:
      return {
        status: 'Out of contact',
        tone: StatusTone.Neutral,
        text: 'The community’s service could not be reached. Nothing was checked and nothing has failed.'
          + since + ' Checking again shortly.',
      };
    case CheckFailure.Refused:
      return {
        status: 'Refused',
        tone: StatusTone.Neutral,
        text: 'The community’s service refused the membership check: ' + error.message + '.',
      };
    case CheckFailure.Unexplained:
      return {
        status: 'Check incomplete',
        tone: StatusTone.Neutral,
        text: 'The membership check did not complete: ' + error.message + '.',
      };
  }
  throw new Error('Unknown check failure');
}
