import type { PatScope } from '../api/types';

/** What a token keeps of its owner's admin standing, the server's rule
 * (`TokenRestriction.dropsAdmin` / `dropsAdminOnApi`): `dropAdmin`, or a roles, databases, pools
 * or branch-only restriction, drops it on the REST API and on MCP; a tools list drops it on the
 * REST API only, since MCP checks the list on every call. A list sent empty restricts as much as a
 * full one. */
export type AdminStanding = 'inherited' | 'dropped' | 'dropped-on-api';

export function adminStanding(scope: PatScope | null | undefined): AdminStanding {
  if (scope == null) return 'inherited';
  if (
    scope.dropAdmin === true || scope.branchOnly === true ||
    scope.roles != null || scope.databases != null || scope.pools != null
  ) return 'dropped';
  if (scope.tools != null) return 'dropped-on-api';
  return 'inherited';
}
