import { useEffect, useState } from 'react';
import { api } from '../api/client';

/** The caller's maximum token lifetime in seconds (whoami): undefined while loading, null when
 *  there is none or it could not be read (the server enforces it at creation either way). */
export function usePatMaximum(): number | null | undefined {
  const [max, setMax] = useState<number | null | undefined>(undefined);
  useEffect(() => {
    api.whoami().then(w => setMax(w.patMaxTtlSec ?? null)).catch(() => setMax(null));
  }, []);
  return max;
}
