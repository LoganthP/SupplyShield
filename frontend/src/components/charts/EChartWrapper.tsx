import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { EChartsOption } from 'echarts';
import { useTheme } from '@/components/layout/ThemeProvider';

interface EChartWrapperProps {
  option: EChartsOption;
  height?: number | string;
  onNodeClick?: (params: Record<string, unknown>) => void;
  className?: string;
}

export function EChartWrapper({ option, height = 280, onNodeClick, className }: EChartWrapperProps) {
  const ref = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const { theme } = useTheme();

  useEffect(() => {
    if (!ref.current) return;
    const instance = echarts.init(ref.current, undefined, { renderer: 'canvas' });
    chartRef.current = instance;

    const ro = new ResizeObserver(() => {
      instance.resize();
    });
    ro.observe(ref.current);

    return () => {
      ro.disconnect();
      instance.dispose();
      chartRef.current = null;
    };
  }, [theme]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption(option, { notMerge: true });
    chart.off('click');
    if (onNodeClick) {
      chart.on('click', (params: unknown) => {
        onNodeClick(params as Record<string, unknown>);
      });
    }
  }, [option, onNodeClick, theme]);

  return <div ref={ref} style={{ width: '100%', height }} className={className} />;
}
