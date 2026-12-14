import { SyntheticEvent } from 'react';
import { Navigate, useParams } from 'react-router-dom';
import type { ConsoleLinkView } from '../api/types';
import { ACTIVITY_EVENTS, reportActivity } from '../auth/idleSession';
import { linkFor } from '../nav/consoleLinks';

/** Input inside the framed page is the user's activity too (the idle timeout): its events never
 *  reach the console's own window. Same-origin pages only; another origin's document is not
 *  readable, and the frame's own navigations load a new document, so this runs at each load. */
function watchFrame(e: SyntheticEvent<HTMLIFrameElement>) {
  try {
    const w = e.currentTarget.contentWindow;
    if (!w) return;
    ACTIVITY_EVENTS.forEach(ev => w.addEventListener(ev, reportActivity, { capture: true, passive: true }));
  } catch {
    /* another origin's page: its input cannot be seen */
  }
}

/** A module's console link shown inside the console: its page in a frame filling the content area,
 *  the sidebar kept. `links` are the ones this session may see;
 *  any other `/link/<module>/<id>` goes to `landing`. */
export default function LinkPanel({ links, landing }: { links: ConsoleLinkView[]; landing: string }) {
  const { module, id } = useParams();
  const link = linkFor(links, module, id);
  if (!link) return <Navigate to={landing} replace />;
  return (
    <div className="link-panel">
      <div className="link-panel-head">
        <h2>{link.label}</h2>
      </div>
      <iframe className="link-panel-frame" src={link.href} title={link.label} onLoad={watchFrame} />
    </div>
  );
}
