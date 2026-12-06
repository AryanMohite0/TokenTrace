import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

export class SectionErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      message: String(error?.message || "Unexpected rendering error in this panel section.")
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <section className="glass-card tt-stack" role="alert">
          <div className="tt-section-head">
            <div className="tt-stack-sm">
              <div className="tt-eyebrow">{this.props.sectionName || "Section"}</div>
              <h2 className="tt-h2">Unable to render this view</h2>
            </div>
            <AlertTriangle size={18} aria-hidden="true" />
          </div>
          <p className="tt-muted-copy">{this.state.message}</p>
          <div className="tt-actions">
            <button
              type="button"
              className="tt-btn tt-btn-secondary tt-btn-sm"
              onClick={() => this.setState({ hasError: false, message: "" })}
            >
              <RotateCcw size={14} aria-hidden="true" />
              Retry section
            </button>
          </div>
        </section>
      );
    }
    return this.props.children;
  }
}

