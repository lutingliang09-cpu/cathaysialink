import React from "react";
import type { TelemetryPoint } from "../types";

interface Props {
  points: TelemetryPoint[];
}

export const SpeedChart: React.FC<Props> = ({ points }) => {
  const width = 560;
  const height = 165;
  const padL = 36;
  const padR = 12;
  const padT = 14;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const data = points.length >= 2 ? points : [
    { rxMbps: 0, txMbps: 0, p0Ms: 0 },
    { rxMbps: 0, txMbps: 0, p0Ms: 0 },
  ];

  const maxSpeed = Math.max(
    10,
    ...data.map((p) => Math.max(p.rxMbps, p.txMbps))
  );

  const toX = (i: number) =>
    padL + (i / Math.max(1, data.length - 1)) * plotW;
  const toY = (v: number) =>
    padT + plotH - (Math.min(v, maxSpeed) / maxSpeed) * plotH;

  const rxLine = data
    .map((p, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toY(p.rxMbps).toFixed(1)}`)
    .join(" ");
  const rxArea = `${rxLine} L${toX(data.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${padL},${(padT + plotH).toFixed(1)} Z`;

  const txLine = data
    .map((p, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toY(p.txMbps).toFixed(1)}`)
    .join(" ");

  return (
    <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "165px", display: "block" }}>
      <defs>
        <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#10b981" stopOpacity="0.38" />
          <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
        </linearGradient>
      </defs>

      {[0, 0.5, 1].map((ratio, idx) => {
        const y = padT + plotH * (1 - ratio);
        const label = (maxSpeed * ratio).toFixed(0);
        return (
          <g key={idx}>
            <line
              x1={padL}
              x2={width - padR}
              y1={y}
              y2={y}
              stroke="rgba(139,155,184,0.18)"
              strokeDasharray="3 4"
            />
            <text
              x={padL - 6}
              y={y + 4}
              textAnchor="end"
              fontSize="10"
              fill="#8b9bb8"
              className="mono"
            >
              {label}
            </text>
          </g>
        );
      })}

      <path d={rxArea} fill="url(#rxGrad)" />
      <path d={rxLine} fill="none" stroke="#10b981" strokeWidth="2.2" strokeLinejoin="round" />
      <path d={txLine} fill="none" stroke="#06b6d4" strokeWidth="1.8" strokeDasharray="4 3" />

      <text x={padL} y={height - 4} fontSize="10.5" fill="#10b981">
        ● 下行 Mbps
      </text>
      <text x={padL + 82} y={height - 4} fontSize="10.5" fill="#06b6d4">
        --- 上行 Mbps
      </text>
      <text x={width - padR} y={height - 4} textAnchor="end" fontSize="10" fill="#8b9bb8">
        实时滚动 45s 遥测
      </text>
    </svg>
  );
};
