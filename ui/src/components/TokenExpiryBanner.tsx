import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { tokenNoticeText } from '../auth/patLifetime';
import { profileSectionPath } from '../pages/profileSections';

/** Above every page of every layout: the caller's tokens that expire soon or that a maximum
 *  stopped, linking to Profile > Access tokens; dismissed until the next sign-in. */
export default function TokenExpiryBanner() {
  const { expiringTokens, stoppedTokens, tokenNoticeDismissed, dismissTokenNotice } = useAuth();
  const text = tokenNoticeText(expiringTokens.length, stoppedTokens.length);
  if (!text || tokenNoticeDismissed) return null;
  return (
    <div className="token-banner" role="status">
      <span>{text}</span>{' '}
      <Link to={profileSectionPath('tokens')}>Replace them on the Access tokens page</Link>
      <button type="button" className="link-button" onClick={dismissTokenNotice}>Dismiss</button>
    </div>
  );
}
