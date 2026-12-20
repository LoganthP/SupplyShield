import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '@/components/layout/ThemeProvider';
import { TopNav } from '@/components/layout/TopNav';
import { ScannerWizardPage } from '@/features/scanner/ScannerWizardPage';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { LandingPage } from '@/features/landing/LandingPage';

vi.mock('@/api/client', () => ({
  apiUrl: (path: string) => `/api${path.startsWith('/') ? path : `/${path}`}`,
  downloadArtifact: vi.fn(),
  api: {
    listScans: vi.fn().mockResolvedValue({ scans: [] }),
    listProjects: vi.fn().mockResolvedValue({ projects: [] }),
    dashboard: vi.fn().mockResolvedValue({
      total_projects: 0,
      total_completed_scans: 0,
      total_dependencies: 0,
      critical_vulnerabilities: 0,
      high_vulnerabilities: 0,
      medium_vulnerabilities: 0,
      low_vulnerabilities: 0,
      unknown_vulnerabilities: 0,
      license_violations: 0,
      projects_requiring_attention: [],
      recent_scans: [],
      vulnerability_trend: [],
      ecosystem_distribution: {},
    }),
    listVulnerabilities: vi.fn().mockResolvedValue({ findings: [], total: 0, page: 1, page_size: 3 }),
    dependencies: vi.fn().mockResolvedValue({ scan_id: '', components: [], edges: [] }),
    uploadLimits: vi.fn().mockResolvedValue({ zip: 134217728, sbom: 52428800, part: 20971520, extracted: 209715200 }),
  },
}));

describe('SupplyShield UI', () => {
  it('renders Observatory landing page hero and transparent demo label', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <ThemeProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <LandingPage />
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText('Understand Everything Your Software Depends On.')).toBeInTheDocument();
    expect(screen.getByText('Observatory Demonstration Dataset')).toBeInTheDocument();
    expect(screen.getByText('Explore the Dependency Universe')).toBeInTheDocument();
  });

  it('renders top navigation links and New Scan button', () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <TopNav />
        </MemoryRouter>
      </ThemeProvider>,
    );
    expect(screen.getByText('SupplyShield')).toBeInTheDocument();
    expect(screen.getAllByText('Overview').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Vulnerabilities').length).toBeGreaterThan(0);
    expect(screen.getAllByText('SBOM').length).toBeGreaterThan(0);
    expect(screen.getAllByText('New Scan').length).toBeGreaterThan(0);
  });

  it('renders honest empty state when no scans exist on dashboard', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <ThemeProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <DashboardPage />
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText('No scans recorded yet')).toBeInTheDocument();
    expect(screen.getByText('Scan Your First Project')).toBeInTheDocument();
  });

  it('renders repository scanner wizard source options', () => {
    render(
      <ThemeProvider>
        <MemoryRouter>
          <ScannerWizardPage />
        </MemoryRouter>
      </ThemeProvider>,
    );
    expect(screen.getByText('GitHub Repository')).toBeInTheDocument();
    expect(screen.getByText('ZIP Archive')).toBeInTheDocument();
    expect(screen.getByText('Import SBOM')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Start Security Scan/i })).toBeInTheDocument();
  });
});
