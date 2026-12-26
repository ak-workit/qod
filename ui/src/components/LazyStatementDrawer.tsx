import { lazy, Suspense, type ComponentProps } from 'react';

const Drawer = lazy(() => import('./StatementDrawer').then(m => ({ default: m.StatementDrawer })));

/** The statement drawer, loaded when a statement is first opened: it carries the SQL formatter. The
 *  list behind it stays on screen meanwhile. */
export function StatementDrawer(props: ComponentProps<typeof Drawer>) {
  return <Suspense fallback={null}><Drawer {...props} /></Suspense>;
}
