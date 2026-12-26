import { Component, Suspense, type ReactNode } from 'react';
import { reloadIfUpgraded } from '../reloadOnUpgrade';

/** The content column around the page shown: pages are loaded when they are first opened. One that
 *  cannot be loaded, or fails, shows why and leaves the sidebar working; `path` changing clears it.
 *  After an upgrade of the manager the console reloads itself instead. */
export default class PageBoundary extends Component<
  { path: string; children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  componentDidCatch() {
    void reloadIfUpgraded();
  }

  componentDidUpdate(prev: { path: string }) {
    if (this.state.error && prev.path !== this.props.path) this.setState({ error: null });
  }

  render() {
    if (this.state.error) {
      return (
        <div className="card" role="alert">
          <p style={{ color: 'var(--bad)' }}>This page could not be shown: {this.state.error.message}</p>
          <button type="button" onClick={() => window.location.reload()}>Reload the console</button>
        </div>
      );
    }
    return <Suspense fallback={<div className="loading">Loading…</div>}>{this.props.children}</Suspense>;
  }
}
