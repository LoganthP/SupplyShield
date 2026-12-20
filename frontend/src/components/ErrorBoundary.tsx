import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';
import { Button, Card } from '@/components/ui/primitives';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error.message || 'An unexpected interface error occurred.' };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('SupplyShield UI boundary caught error:', error, info.componentStack);
  }

  render() {
    if (!this.state.hasError) return this.props.children;
    return (
      <Card className="mx-auto my-16 max-w-lg p-8 text-center space-y-4">
        <AlertTriangle className="mx-auto h-9 w-9 text-amber-500" />
        <h2 className="text-lg font-bold text-foreground">Something went wrong rendering this view</h2>
        <p className="text-sm text-muted-foreground">{this.state.message}</p>
        <div className="flex justify-center gap-2">
          <Button
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="gap-1.5"
          >
            <RotateCcw className="h-4 w-4" /> Try again
          </Button>
          <Button variant="outline" onClick={() => window.location.assign('/')}>
            Return home
          </Button>
        </div>
      </Card>
    );
  }
}
