import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Dashboard render failed", error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.error) {
      return (
        <div className="shell">
          <section className="panel panel-error" role="alert">
            <h1>Dashboard error</h1>
            <p>{this.state.error.message}</p>
            <button type="button" className="button" onClick={() => window.location.reload()}>
              Reload dashboard
            </button>
          </section>
        </div>
      );
    }
    return this.props.children;
  }
}
