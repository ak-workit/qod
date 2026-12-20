import type { PatScope } from '../api/types';

/** What a token keeps of its owner's admin standing, the server's rule
 * (`TokenRestriction.dropsAdmin` / `dropsAdminOnApi`): `dropAdmin`, a roles, databases, pools or
 * branch-only restriction, or a verb ceiling other than RO or ALL, drops it on the REST API and on
 * MCP; a tools list drops it on the REST API only, since MCP checks the list on every call. A list
 * sent empty restricts as much as a full one. */
const KEEPS_ADMIN_CEILINGS = new Set(['RO', 'ALL']);

export type AdminStanding = 'inherited' | 'dropped' | 'dropped-on-api';

export function adminStanding(scope: PatScope | null | undefined): AdminStanding {
  if (scope == null) return 'inherited';
  if (
    scope.dropAdmin === true || scope.branchOnly === true ||
    scope.roles != null || scope.databases != null || scope.pools != null ||
    (scope.verbCeiling != null && !KEEPS_ADMIN_CEILINGS.has(scope.verbCeiling.toUpperCase()))
  ) return 'dropped';
  if (scope.tools != null) return 'dropped-on-api';
  return 'inherited';
}
