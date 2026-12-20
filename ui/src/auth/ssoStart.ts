/** Where the console starts an SSO sign-in: the manager's `/api/auth/oidc/start`, naming the tenant
  * whose identity provider signs the user in (none for the system login) and `returnTo`, the
  * console page the browser is on, where the manager sends the browser once the sign-in completes
  * (`OidcSsoService.safeReturn` keeps it to a path of this origin). So a deep link such as
  * `/ui/t/acme/pools` opens that page after the trip to the identity provider, not the landing
  * page. The page's `error` parameter, the code a failed sign-in came back with, is left out, so a
  * retry that succeeds does not land on the error card's URL again.
  */
export function ssoStartUrl(tenant: string | undefined, pathname: string, search: string): string {
  const page = new URLSearchParams(search);
  page.delete('error');
  const rest = page.toString();
  const params = new URLSearchParams();
  if (tenant) params.set('tenant', tenant);
  params.set('returnTo', pathname + (rest ? `?${rest}` : ''));
  return `/api/auth/oidc/start?${params.toString()}`;
}
