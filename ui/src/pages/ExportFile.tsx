import { useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { api, errorMessage } from '../api/client';
import { downloadExport, isNoExportOfYours, oneCall } from '../api/exports';
import type { ExportJob } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ExportFileBody } from '../components/ExportFileBody';

/** `/exports/:id`: where the link of an export leads when it needs a sign-in. The file goes down on a
  * click alone: a browser that restores its tabs opens this page again, and must download nothing. */
export default function ExportFile() {
  const { id = '' } = useParams();
  const { username, tenant, logout } = useAuth();
  const [job, setJob] = useState<ExportJob | null>(null);
  const [notYours, setNotYours] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [asked, setAsked] = useState(0);
  const run = useRef(oneCall(setBusy));

  useEffect(() => {
    let shown = true;
    setError(null);
    api.getExport(id).then(
      r => { if (shown) setJob(r.job); },
      e => {
        if (!shown) return;
        if (isNoExportOfYours(e)) setNotYours(true);
        else setError(errorMessage(e));
      },
    );
    return () => { shown = false; };
  }, [id, asked]);

  function download(j: ExportJob) {
    void run.current('download', async () => {
      setError(null);
      try {
        await downloadExport(j, api, url => window.location.assign(url));
      } catch (e) {
        setError(errorMessage(e));
      }
    });
  }

  return (
    <ExportFileBody
      job={job} notYours={notYours} error={error} busy={busy !== null} username={username ?? ''} tenant={tenant}
      onRead={() => setAsked(n => n + 1)} onDownload={download} onSignOut={() => void logout()}
    />
  );
}
