import type { Me, ServiceView } from "../api/types";

/** The page's title: the most urgent thing on it, or whose apps these are. */
export function portalHeadline(user: Me["user"], services: ServiceView[]): string {
  const failed = services.filter((s) => s.status === "error");
  if (failed.length > 1) return `${failed.length} apps need attention`;
  const [only] = failed;
  if (only) return `${only.name} needs attention`;
  const first = user.name.trim().split(/\s+/)[0] || user.username;
  return `${first}'s apps`;
}
