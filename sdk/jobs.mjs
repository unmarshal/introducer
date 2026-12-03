// Pure domain core for feature-flagged Jobs & Blind Talent Pool (`features.jobs`).
// Zero DOM, storage, clock, or network access.

import { requireValue } from './crypto.mjs';

export const JobCardKind = Object.freeze({
  Role: 'role',
  Talent: 'talent',
});

export const JobStatus = Object.freeze({
  Open: 'open',
  Filled: 'filled',
  Paused: 'paused',
});

export const ExperienceBand = Object.freeze({
  Entry: 'entry',
  Mid: 'mid',
  Senior: 'senior',
  Executive: 'executive',
});

export const WorkType = Object.freeze({
  FullTime: 'full_time',
  Contract: 'contract',
  Cycle: 'cycle',
  Advisory: 'advisory',
});

export const Availability = Object.freeze({
  Active: 'active',
  Open: 'open',
  Advisory: 'advisory',
});

export const JobVisibility = Object.freeze({
  ActiveOnly: 'active_only',
  IncludeClosed: 'include_closed',
});

export const JOB_TRACKS = Object.freeze([
  'Policy',
  'Legal',
  'Comms',
  'Data & Tech',
  'Operations',
  'Fundraising',
  'Organizing',
  'Leadership',
]);

function boundedText(raw, label, min, max) {
  requireValue(typeof raw === 'string', 'Invalid ' + label);
  const cleaned = raw.trim();
  requireValue(cleaned.length >= min && cleaned.length <= max, 'Invalid ' + label);
  requireValue(!/[\x00-\x1f\x7f]/u.test(cleaned), 'Invalid ' + label);
  return cleaned;
}

export function parseSkills(raw) {
  const parts = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(',')
      : null;
  requireValue(parts !== null, 'Enter 1 to 12 skills');
  const seen = new Set();
  for (const item of parts) {
    if (typeof item !== 'string') continue;
    const normalized = item.trim().replace(/\s+/gu, ' ').toLowerCase();
    if (!normalized) continue;
    requireValue(normalized.length <= 32 && !/[\x00-\x1f\x7f]/u.test(normalized), 'Each skill must be 1 to 32 characters');
    seen.add(normalized);
  }
  const skills = [...seen];
  requireValue(skills.length >= 1 && skills.length <= 12, 'Enter 1 to 12 skills');
  return skills;
}

const JOB_KEYS = Object.freeze([
  'v', 'kind', 'track', 'experience', 'work_type', 'location', 'skills', 'status', 'compensation', 'availability',
]);

export function parseJobPayload(raw) {
  requireValue(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'Invalid job payload');
  for (const key of Object.keys(raw)) {
    requireValue(JOB_KEYS.includes(key), 'Unknown job field: ' + key);
  }
  const version = raw.v ?? 1;
  requireValue(version === 1, 'Unsupported job payload version');

  const kind = raw.kind;
  requireValue(kind === JobCardKind.Role || kind === JobCardKind.Talent, 'Invalid job card kind');

  const track = raw.track;
  requireValue(JOB_TRACKS.includes(track), 'Select a valid track');

  const experience = raw.experience;
  requireValue(Object.values(ExperienceBand).includes(experience), 'Select a valid experience level');

  const work_type = raw.work_type;
  requireValue(Object.values(WorkType).includes(work_type), 'Select a valid work type');

  const location = boundedText(raw.location, 'location', 1, 80);
  const skills = parseSkills(raw.skills);

  const status = raw.status ?? JobStatus.Open;
  if (kind === JobCardKind.Role) {
    requireValue(status === JobStatus.Open || status === JobStatus.Filled, 'Invalid role status');
    const compensationRaw = raw.compensation;
    const compensation = compensationRaw === undefined || compensationRaw === ''
      ? undefined
      : boundedText(compensationRaw, 'compensation', 1, 80);
    requireValue(raw.availability === undefined, 'Roles cannot specify candidate availability');
    return {
      v: 1,
      kind,
      track,
      experience,
      work_type,
      location,
      skills,
      status,
      ...(compensation === undefined ? {} : { compensation }),
    };
  }

  requireValue(status === JobStatus.Open || status === JobStatus.Paused, 'Invalid talent status');
  const availability = raw.availability;
  requireValue(Object.values(Availability).includes(availability), 'Select candidate availability');
  requireValue(raw.compensation === undefined || raw.compensation === '', 'Talent cards cannot set compensation');
  return {
    v: 1,
    kind,
    track,
    experience,
    work_type,
    location,
    skills,
    status,
    availability,
  };
}

export function jobCategoryForKind(kind) {
  switch (kind) {
    case JobCardKind.Role:
      return 'Open Roles';
    case JobCardKind.Talent:
      return 'Talent Pool';
    default:
      throw new Error('Unknown JobCardKind: ' + kind);
  }
}

export function isJobActive(job) {
  return Boolean(job && job.status === JobStatus.Open);
}

export function experienceLabel(band) {
  switch (band) {
    case ExperienceBand.Entry:
      return '0–2 yrs';
    case ExperienceBand.Mid:
      return '3–5 yrs';
    case ExperienceBand.Senior:
      return '5–10 yrs';
    case ExperienceBand.Executive:
      return '10+ yrs';
    default:
      throw new Error('Unknown ExperienceBand: ' + band);
  }
}

export function workTypeLabel(type) {
  switch (type) {
    case WorkType.FullTime:
      return 'Full-time';
    case WorkType.Contract:
      return 'Contract';
    case WorkType.Cycle:
      return 'Campaign cycle';
    case WorkType.Advisory:
      return 'Advisory';
    default:
      throw new Error('Unknown WorkType: ' + type);
  }
}

export function availabilityLabel(availability) {
  switch (availability) {
    case Availability.Active:
      return 'Actively looking';
    case Availability.Open:
      return 'Open to right role';
    case Availability.Advisory:
      return 'Advisory / Part-time';
    default:
      throw new Error('Unknown Availability: ' + availability);
  }
}

export function jobStatusLabel(job) {
  switch (job.status) {
    case JobStatus.Filled:
      return 'Filled';
    case JobStatus.Paused:
      return 'Paused';
    case JobStatus.Open:
      return job.kind === JobCardKind.Talent ? availabilityLabel(job.availability) : 'Open role';
    default:
      throw new Error('Unknown JobStatus: ' + job.status);
  }
}

export function filterJobCards(posts, {
  kind,
  track = '',
  experience = '',
  workType = '',
  query = '',
  visibility = JobVisibility.ActiveOnly,
} = {}) {
  const tokens = String(query ?? '').trim().toLowerCase().split(/\s+/u).filter(Boolean);
  return (posts ?? []).filter(post => {
    const job = post?.job;
    if (!job || job.kind !== kind) return false;
    if (visibility === JobVisibility.ActiveOnly && !isJobActive(job)) return false;
    if (track && job.track !== track) return false;
    if (experience && job.experience !== experience) return false;
    if (workType && job.work_type !== workType) return false;
    if (!tokens.length) return true;
    const haystack = [
      post.title,
      post.body,
      job.track,
      job.location,
      job.compensation ?? '',
      ...job.skills,
      post.author?.handle ? '@' + post.author.handle : '',
    ].join(' ').toLowerCase();
    return tokens.every(token => haystack.includes(token));
  });
}

const NAME_PREFIX = 'Name / Role: ';
const CONTACT_PREFIX = 'Contact: ';
const RESUME_PREFIX = 'Background / Resume: ';

/**
 * Formats an optional Name/Role and Resume summary alongside Contact inside
 * the existing `paddedSizes.contact` reveal string. Plain contact-only reveals
 * remain exact single-line strings for backwards compatibility.
 */
export function formatRevealPacket({ name = '', contact = '', resume = '' } = {}) {
  const cleanContact = String(contact ?? '').trim();
  requireValue(cleanContact.length > 0, 'Enter contact details to share');
  const cleanName = String(name ?? '').trim().replace(/[\r\n]+/gu, ' ');
  const cleanResume = String(resume ?? '').trim();
  if (!cleanName && !cleanResume) return cleanContact;

  const lines = [];
  if (cleanName) lines.push(NAME_PREFIX + cleanName);
  lines.push(CONTACT_PREFIX + cleanContact);
  if (cleanResume) lines.push(RESUME_PREFIX + cleanResume);
  return lines.join('\n');
}

export function parseRevealPacket(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return { name: '', contact: '', resume: '', structured: false };
  const lines = text.split(/\r?\n/u);
  let name = '';
  let contact = '';
  let resumeLines = [];
  let inResume = false;
  let structured = false;

  for (const line of lines) {
    if (line.startsWith(NAME_PREFIX)) {
      inResume = false;
      structured = true;
      name = line.slice(NAME_PREFIX.length).trim();
    } else if (line.startsWith(CONTACT_PREFIX)) {
      inResume = false;
      structured = true;
      contact = line.slice(CONTACT_PREFIX.length).trim();
    } else if (line.startsWith(RESUME_PREFIX)) {
      structured = true;
      inResume = true;
      resumeLines.push(line.slice(RESUME_PREFIX.length).trim());
    } else if (inResume) {
      resumeLines.push(line);
    } else if (structured) {
      contact = contact ? contact + '\n' + line : line;
    }
  }
  if (!structured || !contact) {
    return { name: '', contact: text, resume: '', structured: false };
  }
  return {
    name,
    contact,
    resume: resumeLines.join('\n').trim(),
    structured: true,
  };
}
