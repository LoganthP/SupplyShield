import type { ScanOptions } from '@/types';

export const defaults: ScanOptions = {
  vulnerability_analysis: true,
  sbom_generation: true,
  license_analysis: true,
  include_dev_dependencies: true,
  dependency_graph: true,
  deep_analysis: false,
};
export function readOptions() {
  const result = { ...defaults };
  try {
    const data = JSON.parse(localStorage.getItem('supplyshield-scan-options') || '{}');
    for (const key of Object.keys(result) as (keyof ScanOptions)[])
      if (typeof data[key] === 'boolean') result[key] = data[key];
  } catch {
    return result;
  }
  return result;
}
