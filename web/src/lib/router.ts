export type Route =
  | { name: "dashboard" }
  | { name: "campaign"; campaignId: string }
  | { name: "finding"; campaignId: string; findingId: string }
  | { name: "not-found"; path: string };

export function parseRoute(hash: string): Route {
  const withoutMarker = hash.startsWith("#") ? hash.slice(1) : hash;
  const path = withoutMarker.length === 0 ? "/" : withoutMarker;
  const segments = path.split("/").filter((segment) => segment.length > 0);
  if (segments.length === 0) {
    return { name: "dashboard" };
  }
  if (segments[0] !== "campaigns" || segments.length < 2) {
    return { name: "not-found", path };
  }
  const campaignId = decodeURIComponent(segments[1]);
  if (segments.length === 2) {
    return { name: "campaign", campaignId };
  }
  if (segments.length === 4 && segments[2] === "findings") {
    return { name: "finding", campaignId, findingId: decodeURIComponent(segments[3]) };
  }
  return { name: "not-found", path };
}

export function campaignHref(campaignId: string): string {
  return `#/campaigns/${encodeURIComponent(campaignId)}`;
}

export function findingHref(campaignId: string, findingId: string): string {
  return `#/campaigns/${encodeURIComponent(campaignId)}/findings/${encodeURIComponent(findingId)}`;
}
