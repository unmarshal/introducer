// This is a local development trust domain, not an issued production community.
// Deployments must choose a stable unique ID before accepting real enrollments.
export const deployment = {
  id: import.meta.env.VITE_DEPLOYMENT_ID || "introducer:local-prototype:v1",
  name: import.meta.env.VITE_COMMUNITY_NAME || "Introducer prototype",
};
