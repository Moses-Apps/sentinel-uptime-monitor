import React from 'react';
import ReactDOM from 'react-dom/client';
import { QueryClientProvider } from '@tanstack/react-query';
import App from './App';
import ErrorBoundary from './components/ErrorBoundary';
import './styles/theme.css';
import './App.css';
import { installBrowserLogger } from './moses-browser-logger';
import { queryClient } from './api/queryClient';

// Moses browser-log reporter (BLF-B). Fire-and-forget; silent no-op when
// the build-time chart_id / deployment_id env vars are absent.
void installBrowserLogger();

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>
    </ErrorBoundary>
  </React.StrictMode>,
);
