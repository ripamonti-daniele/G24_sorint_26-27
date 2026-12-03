import React, { useId } from 'react';

export interface RangeSliderStep {
  value: number;
  label: string;
  description?: string;
}

export type RangeSliderAccent = 'cyan' | 'emerald' | 'amber' | 'rose' | 'violet';

export interface RangeSliderProps {
  label: string;
  value: number;
  min?: number;
  max?: number;
  step?: number;
  steps?: RangeSliderStep[];
  valueLabel?: string;
  description?: string;
  accent?: RangeSliderAccent;
  disabled?: boolean;
  compact?: boolean;
  onChange: (value: number) => void;
  className?: string;
}

const ACCENT_TOKENS: Record<
  RangeSliderAccent,
  { hex: string; fill: string; badge: string; activeText: string }
> = {
  cyan: {
    hex: '#22d3ee',
    fill: 'from-cyan-500 to-sky-400',
    badge: 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40',
    activeText: 'text-cyan-300 font-semibold',
  },
  emerald: {
    hex: '#10b981',
    fill: 'from-emerald-500 to-teal-400',
    badge: 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40',
    activeText: 'text-emerald-300 font-semibold',
  },
  amber: {
    hex: '#f59e0b',
    fill: 'from-amber-500 to-yellow-400',
    badge: 'bg-amber-500/15 text-amber-200 border-amber-500/40',
    activeText: 'text-amber-300 font-semibold',
  },
  rose: {
    hex: '#f43f5e',
    fill: 'from-rose-500 to-orange-400',
    badge: 'bg-rose-500/15 text-rose-200 border-rose-500/40',
    activeText: 'text-rose-300 font-semibold',
  },
  violet: {
    hex: '#a78bfa',
    fill: 'from-violet-500 to-indigo-400',
    badge: 'bg-violet-500/15 text-violet-200 border-violet-500/40',
    activeText: 'text-violet-300 font-semibold',
  },
};

export const RangeSlider: React.FC<RangeSliderProps> = ({
  label,
  value,
  min = 0,
  max = 100,
  step = 1,
  steps,
  valueLabel,
  description,
  accent = 'cyan',
  disabled = false,
  compact = false,
  onChange,
  className = '',
}) => {
  const inputId = useId();
  const theme = ACCENT_TOKENS[accent];

  const hasDiscreteSteps = Boolean(steps && steps.length >= 2);
  let activeIndex = 0;
  if (hasDiscreteSteps && steps) {
    let bestDist = Infinity;
    steps.forEach((s, idx) => {
      const dist = Math.abs(s.value - value);
      if (dist < bestDist) {
        bestDist = dist;
        activeIndex = idx;
      }
    });
  }

  const effectiveMin = hasDiscreteSteps ? 0 : min;
  const effectiveMax = hasDiscreteSteps && steps ? steps.length - 1 : max;
  const effectiveStep = hasDiscreteSteps ? 1 : step;
  const effectiveVal = hasDiscreteSteps ? activeIndex : value;

  const span = Math.max(0.0001, effectiveMax - effectiveMin);
  const fillPct = Math.max(0, Math.min(100, ((effectiveVal - effectiveMin) / span) * 100));

  const currentStepObj = hasDiscreteSteps && steps ? steps[activeIndex] : undefined;
  const displayBadge = valueLabel ?? currentStepObj?.label ?? String(value);
  const displayDescription = currentStepObj?.description ?? description;

  return (
    <div
      className={`${
        compact ? 'space-y-2' : 'space-y-2.5'
      } ${className}`}
      style={{ '--slider-accent': theme.hex } as React.CSSProperties}
    >
      {/* Header Label + Prominent Value Badge */}
      <div className="flex items-center justify-between gap-3">
        <label
          htmlFor={inputId}
          className={`${compact ? 'text-xs' : 'text-sm'} font-semibold text-slate-100 select-none`}
        >
          {label}
        </label>
        <span
          className={`px-2.5 py-0.5 rounded-full border font-mono font-bold shrink-0 ${
            compact ? 'text-xs' : 'text-xs sm:text-sm'
          } ${theme.badge}`}
        >
          {displayBadge}
        </span>
      </div>

      {/* Track + Fill Bar + Accessible Input */}
      <div className="relative h-6 flex items-center">
        <div className="w-full h-3 rounded-full bg-slate-800/95 border border-slate-700/80 overflow-hidden pointer-events-none">
          <div
            className={`h-full rounded-full bg-gradient-to-r ${theme.fill} transition-all duration-150`}
            style={{ width: `${fillPct}%` }}
          />
        </div>

        {/* Tick dots when discrete steps are defined */}
        {hasDiscreteSteps && steps && (
          <div className="absolute inset-x-2 flex justify-between pointer-events-none">
            {steps.map((s, idx) => (
              <span
                key={s.value}
                className={`w-1.5 h-1.5 rounded-full ${
                  idx <= activeIndex ? 'bg-white/80' : 'bg-slate-600'
                }`}
              />
            ))}
          </div>
        )}

        <input
          id={inputId}
          type="range"
          min={effectiveMin}
          max={effectiveMax}
          step={effectiveStep}
          value={effectiveVal}
          disabled={disabled}
          aria-label={label}
          aria-valuetext={displayBadge}
          onChange={(e) => {
            const raw = Number(e.target.value);
            if (hasDiscreteSteps && steps) {
              const target = steps[Math.round(raw)];
              if (target) onChange(target.value);
            } else {
              onChange(raw);
            }
          }}
          className="ecr-range-input absolute inset-0 w-full h-6"
        />
      </div>

      {/* Clickable Discrete Step Labels */}
      {hasDiscreteSteps && steps && (
        <div className="flex items-center justify-between gap-1">
          {steps.map((s, idx) => {
            const isCurrent = idx === activeIndex;
            return (
              <button
                key={s.value}
                type="button"
                disabled={disabled}
                onClick={() => onChange(s.value)}
                className={`text-xs transition-colors rounded px-1.5 py-0.5 disabled:opacity-50 ${
                  isCurrent
                    ? theme.activeText
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {s.label}
              </button>
            );
          })}
        </div>
      )}

      {/* Contextual Explanation */}
      {displayDescription && (
        <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
          {displayDescription}
        </p>
      )}
    </div>
  );
};
