import React from 'react';

export default function ScoreGauge({ score = 100, grade = 'A+' }) {
  const clampedScore = Math.max(0, Math.min(100, Number(score) || 0));

  let color = '#10B981'; // Emerald
  let riskLevel = 'Low Risk';
  if (clampedScore < 50) {
    color = '#EF4444'; // Red
    riskLevel = 'Critical Risk';
  } else if (clampedScore < 70) {
    color = '#F97316'; // Orange
    riskLevel = 'Elevated Risk';
  } else if (clampedScore < 85) {
    color = '#F59E0B'; // Amber
    riskLevel = 'Moderate Risk';
  }

  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clampedScore / 100) * circumference;

  return (
    <div className="flex flex-col items-center justify-center p-6 bg-slate-900/60 border border-slate-800 rounded-2xl relative overflow-hidden">
      <div className="relative w-44 h-44 flex items-center justify-center">
        <svg className="w-full h-full transform -rotate-90">
          {/* Background circle */}
          <circle
            cx="88"
            cy="88"
            r={radius}
            stroke="currentColor"
            strokeWidth="10"
            className="text-slate-800"
            fill="transparent"
          />
          {/* Progress circle */}
          <circle
            cx="88"
            cy="88"
            r={radius}
            stroke={color}
            strokeWidth="10"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            className="transition-all duration-1000 ease-out"
            fill="transparent"
          />
        </svg>

        {/* Center label */}
        <div className="absolute flex flex-col items-center justify-center text-center">
          <span className="text-4xl font-extrabold text-white font-mono tracking-tight">
            {clampedScore}
          </span>
          <span className="text-xs uppercase font-mono tracking-widest text-slate-400">
            Out of 100
          </span>
          <span
            className="mt-1 text-sm font-black px-2 py-0.5 rounded-full"
            style={{ backgroundColor: `${color}25`, color: color }}
          >
            Grade {grade}
          </span>
        </div>
      </div>

      <div className="mt-3 text-center">
        <div className="text-sm font-semibold text-white tracking-wide">
          {riskLevel}
        </div>
        <p className="text-xs text-slate-400 mt-0.5">
          Based on verified vulnerability findings & weights
        </p>
      </div>
    </div>
  );
}
