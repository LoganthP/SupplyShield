import { lazy, Suspense } from 'react';
import { BrowserRouter, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AnimatePresence, MotionConfig, motion } from 'framer-motion';
import { ThemeProvider } from '@/components/layout/ThemeProvider';
import { TopNav } from '@/components/layout/TopNav';
import { ToastProvider } from '@/components/ui/Toast';
import { ErrorBoundary } from '@/components/ErrorBoundary';

// Route-level code splitting keeps initial JS lightweight
const LandingPage = lazy(() =>
  import('@/features/landing/LandingPage').then((m) => ({ default: m.LandingPage })),
);
const DashboardPage = lazy(() =>
  import('@/features/dashboard/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const ProjectsPage = lazy(() =>
  import('@/features/projects/ProjectsPage').then((m) => ({ default: m.ProjectsPage })),
);
const ProjectDetailPage = lazy(() =>
  import('@/features/projects/ProjectDetailPage').then((m) => ({ default: m.ProjectDetailPage })),
);
const ScannerWizardPage = lazy(() =>
  import('@/features/scanner/ScannerWizardPage').then((m) => ({ default: m.ScannerWizardPage })),
);
const ScanDetailPage = lazy(() =>
  import('@/features/scanner/ScanDetailPage').then((m) => ({ default: m.ScanDetailPage })),
);
const VulnerabilitiesPage = lazy(() =>
  import('@/features/vulnerabilities/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage })),
);
const DependenciesPage = lazy(() =>
  import('@/features/dependencies/DependenciesPage').then((m) => ({ default: m.DependenciesPage })),
);
const Journey = lazy(() => import('@/features/Journey').then((m) => ({ default: m.Journey })));
const Intelligence = lazy(() =>
  import('@/features/Intelligence').then((m) => ({ default: m.Intelligence })),
);
const LicensesPage = lazy(() =>
  import('@/features/licenses/LicensesPage').then((m) => ({ default: m.LicensesPage })),
);
const SBOMPage = lazy(() => import('@/features/sbom/SBOMPage').then((m) => ({ default: m.SBOMPage })));
const ReportsPage = lazy(() =>
  import('@/features/reports/ReportsPage').then((m) => ({ default: m.ReportsPage })),
);
const SettingsPage = lazy(() =>
  import('@/features/settings/SettingsPage').then((m) => ({ default: m.SettingsPage })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 10_000,
    },
  },
});

function AppShell() {
  const location = useLocation();
  const isLanding = location.pathname === '/';

  if (isLanding) {
    return (
      <ErrorBoundary>
        <Suspense
          fallback={
            <div className="flex min-h-screen items-center justify-center font-mono text-xs text-muted-foreground">
              Loading SupplyShield Observatory…
            </div>
          }
        >
          <Routes location={location}>
            <Route path="/" element={<LandingPage />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
    );
  }

  return (
    <div className="min-h-screen flex flex-col">
      <TopNav />
      <div className="workspace flex-1">
        <AnimatePresence mode="wait">
          <motion.main
            key={location.pathname}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            className="mx-auto w-full max-w-[1440px] px-4 py-6 sm:px-6 lg:px-8"
          >
            <ErrorBoundary>
              <Suspense fallback={<p role="status" className="text-sm text-muted-foreground">Loading view…</p>}>
                <Routes location={location}>
                  <Route path="/overview" element={<DashboardPage />} />
                  <Route path="/scan" element={<ScannerWizardPage />} />
                  <Route path="/scans/:id" element={<ScanDetailPage />} />
                  <Route path="/projects" element={<ProjectsPage />} />
                  <Route path="/projects/:id" element={<ProjectDetailPage />} />
                  <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
                  <Route path="/journey" element={<Journey />} />
                  <Route path="/intelligence" element={<Intelligence />} />
                  <Route path="/dependencies" element={<DependenciesPage />} />
                  <Route path="/licenses" element={<LicensesPage />} />
                  <Route path="/sbom" element={<SBOMPage />} />
                  <Route path="/reports" element={<ReportsPage />} />
                  <Route path="/settings" element={<SettingsPage />} />
                  <Route path="*" element={<DashboardPage />} />
                </Routes>
              </Suspense>
            </ErrorBoundary>
          </motion.main>
        </AnimatePresence>
      </div>
      <footer className="border-t border-border/70 py-4 text-center text-xs text-muted-foreground">
        SupplyShield · Know Every Dependency. Secure Every Release. · Evidence-based SCA powered by
        OSV-Scanner, Anchore Syft &amp; ScanCode Toolkit.
      </footer>
    </div>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ThemeProvider>
        <QueryClientProvider client={queryClient}>
          <ToastProvider>
            <BrowserRouter>
              <AppShell />
            </BrowserRouter>
          </ToastProvider>
        </QueryClientProvider>
      </ThemeProvider>
    </MotionConfig>
  );
}
export default App;
