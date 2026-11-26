import React from 'react';
import { Card } from '../ui/Card';
import type { CategoryDistribution } from '../../types';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts';
import { PieChart as PieIcon } from 'lucide-react';

interface ThreatDistributionChartProps {
  data: CategoryDistribution[];
}

export const ThreatDistributionChart: React.FC<ThreatDistributionChartProps> = ({ data }) => {
  return (
    <Card
      title={
        <div className="flex items-center gap-2">
          <PieIcon className="w-4 h-4 text-purple-400" />
          <span>Threat Distribution</span>
        </div>
      }
      subtitle="Analyses categorized by vector type"
      className="col-span-1"
    >
      <div className="h-52 w-full flex items-center justify-center">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              innerRadius={50}
              outerRadius={75}
              paddingAngle={4}
              dataKey="value"
              stroke="none"
            >
              {data.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: 'rgba(15, 23, 42, 0.95)',
                border: '1px solid rgba(168, 85, 247, 0.3)',
                borderRadius: '8px',
                fontSize: '12px',
                color: '#e2e8f0',
              }}
              formatter={(val: any) => [`${val} analyses`, 'Count']}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>

      <div className="grid grid-cols-2 gap-2 mt-2 pt-3 border-t border-slate-800/80">
        {data.map((item) => (
          <div key={item.name} className="flex items-center justify-between text-xs">
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
              <span className="text-slate-300">{item.name}</span>
            </div>
            <span className="font-mono text-slate-400 font-semibold">{item.percentage}%</span>
          </div>
        ))}
      </div>
    </Card>
  );
};
