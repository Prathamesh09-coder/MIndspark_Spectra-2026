"use client";

import { useEffect, useRef, useState } from "react";
import { Shield, GitBranch, Terminal, Boxes, Lock, CheckCircle2, RefreshCw, Cpu, Layers } from "lucide-react";

const features = [
  {
    number: "01",
    title: "Multi-Ecosystem SBOM Ingestion",
    description: "High-fidelity CycloneDX SBOM generation across npm lockfile v2 and Maven pom.xml. Maps canonical PURLs and licenses for 1,000+ packages without missing sub-dependencies.",
    visual: "sbom",
  },
  {
    number: "02",
    title: "Graph Reachability & Choke-Point Analysis",
    description: "Prunes alert fatigue by 90% by distinguishing build-time tools (Webpack, Karma) from true production exposures. Isolates central choke points like @angular/core.",
    visual: "graph",
  },
  {
    number: "03",
    title: "Constraint-Aware Remediation (Member 3)",
    description: "Calculates minimal SemVer perturbations. Flags breaking major jumps as BLOCKED_BY_CONSTRAINT to prevent silent build breakages, while approving safe in-range patches.",
    visual: "remediation",
  },
  {
    number: "04",
    title: "Isolated Docker Sandbox Verification (Member 4)",
    description: "Every proposed patch is automatically compiled and tested in hermetic Docker runner containers with test suites and rescan diffs, signed by cryptographic receipts.",
    visual: "verification",
  },
];

function SbomVisual() {
  return (
    <svg viewBox="0 0 200 160" className="w-full h-full text-primary">
      <defs>
        <clipPath id="sbomClip">
          <rect x="30" y="20" width="140" height="120" rx="6" />
        </clipPath>
      </defs>
      <rect x="30" y="20" width="140" height="120" rx="6" fill="none" stroke="currentColor" strokeWidth="2" opacity="0.6" />
      <g clipPath="url(#sbomClip)">
        {[0, 1, 2, 3, 4].map((i) => (
          <g key={i}>
            <rect
              x="40"
              y={32 + i * 22}
              width="120"
              height="14"
              rx="3"
              fill="currentColor"
              opacity="0.15"
            />
            <circle cx="50" cy={39 + i * 22} r="3" fill="currentColor" opacity="0.8" />
            <line x1="60" y1={39 + i * 22} x2="140" y2={39 + i * 22} stroke="currentColor" strokeWidth="2" strokeDasharray="4 2" opacity="0.5">
              <animate attributeName="stroke-dashoffset" values="0;12" dur="2s" repeatCount="indefinite" />
            </line>
          </g>
        ))}
      </g>
    </svg>
  );
}

function GraphVisual() {
  return (
    <svg viewBox="0 0 200 160" className="w-full h-full text-red-500">
      <circle cx="100" cy="80" r="14" fill="currentColor" opacity="0.2" />
      <circle cx="100" cy="80" r="8" fill="currentColor">
        <animate attributeName="r" values="8;11;8" dur="2s" repeatCount="indefinite" />
      </circle>
      {[0, 1, 2, 3, 4, 5].map((i) => {
        const angle = (i * 60) * (Math.PI / 180);
        const radius = 50;
        const cx = 100 + Math.cos(angle) * radius;
        const cy = 80 + Math.sin(angle) * radius;
        return (
          <g key={i}>
            <line x1="100" y1="80" x2={cx} y2={cy} stroke="currentColor" strokeWidth="1.5" strokeDasharray="3 3" opacity="0.4">
              <animate attributeName="opacity" values="0.3;0.8;0.3" dur="2s" begin={`${i * 0.2}s`} repeatCount="indefinite" />
            </line>
            <circle cx={cx} cy={cy} r="5" fill="none" stroke="currentColor" strokeWidth="2" />
          </g>
        );
      })}
    </svg>
  );
}

function RemediationVisual() {
  return (
    <svg viewBox="0 0 200 160" className="w-full h-full text-amber-500">
      <rect x="25" y="45" width="65" height="70" rx="4" fill="none" stroke="currentColor" strokeWidth="2" opacity="0.6" />
      <text x="57" y="85" textAnchor="middle" fontSize="12" fontFamily="monospace" fill="currentColor" fontWeight="bold">v15.1.0</text>
      <text x="57" y="100" textAnchor="middle" fontSize="9" fontFamily="monospace" fill="currentColor" opacity="0.7">BLOCKED</text>

      <path d="M 95 80 L 115 80" stroke="currentColor" strokeWidth="2" markerEnd="url(#arrow)" />

      <rect x="120" y="45" width="65" height="70" rx="4" fill="currentColor" fillOpacity="0.1" stroke="currentColor" strokeWidth="2" />
      <text x="152" y="85" textAnchor="middle" fontSize="12" fontFamily="monospace" fill="currentColor" fontWeight="bold">v18.2.0</text>
      <text x="152" y="100" textAnchor="middle" fontSize="9" fontFamily="monospace" fill="currentColor" opacity="0.9">PROPOSED</text>
    </svg>
  );
}

function VerificationVisual() {
  return (
    <svg viewBox="0 0 200 160" className="w-full h-full text-green-500">
      <rect x="35" y="30" width="130" height="100" rx="8" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="M 60 80 L 85 105 L 140 55" fill="none" stroke="currentColor" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round">
        <animate attributeName="stroke-dasharray" values="0,150;150,0" dur="2s" repeatCount="indefinite" />
      </path>
      <circle cx="100" cy="80" r="45" fill="none" stroke="currentColor" strokeWidth="1" strokeDasharray="4 4" opacity="0.4">
        <animateTransform attributeName="transform" type="rotate" from="0 100 80" to="360 100 80" dur="8s" repeatCount="indefinite" />
      </circle>
    </svg>
  );
}

const visuals: Record<string, React.FC> = {
  sbom: SbomVisual,
  graph: GraphVisual,
  remediation: RemediationVisual,
  verification: VerificationVisual,
};

export function FeaturesSection() {
  const [activeFeature, setActiveFeature] = useState(0);
  const [isVisible, setIsVisible] = useState(false);
  const sectionRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setIsVisible(true);
        }
      },
      { threshold: 0.1 }
    );

    if (sectionRef.current) {
      observer.observe(sectionRef.current);
    }

    return () => observer.disconnect();
  }, []);

  return (
    <section
      id="features"
      ref={sectionRef}
      className="relative py-24 lg:py-32 border-t border-border/40"
    >
      <div className="max-w-[1400px] mx-auto px-6 lg:px-12">
        {/* Section Header */}
        <div className="mb-16 lg:mb-24">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-xs font-mono text-primary mb-4">
            <Cpu className="w-3.5 h-3.5" />
            Core Platform Architecture
          </div>
          <h2
            className={`text-4xl lg:text-6xl font-display font-bold tracking-tight transition-all duration-700 ${
              isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
            }`}
          >
            Four interconnected layers.
            <br />
            <span className="text-muted-foreground font-normal">Zero unverified code changes.</span>
          </h2>
        </div>

        {/* Features Grid */}
        <div className="grid lg:grid-cols-12 gap-8 lg:gap-12">
          {/* Left: Feature List */}
          <div className="lg:col-span-6 space-y-3">
            {features.map((feature, index) => {
              const isActive = activeFeature === index;
              return (
                <div
                  key={feature.number}
                  onClick={() => setActiveFeature(index)}
                  className={`p-6 rounded-2xl border transition-all duration-300 cursor-pointer ${
                    isActive
                      ? "bg-card border-primary/50 shadow-md translate-x-2"
                      : "bg-muted/10 border-border/40 hover:bg-muted/30 hover:border-border/80"
                  }`}
                >
                  <div className="flex items-start gap-4">
                    <span className="font-mono text-xs font-bold text-primary px-2 py-1 rounded bg-primary/10 border border-primary/20">
                      {feature.number}
                    </span>
                    <div className="space-y-1.5 flex-1">
                      <h3 className="text-lg font-semibold tracking-tight text-foreground">
                        {feature.title}
                      </h3>
                      <p className="text-sm text-muted-foreground leading-relaxed">
                        {feature.description}
                      </p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Right: Interactive Visual Preview Card */}
          <div className="lg:col-span-6 flex items-center justify-center">
            <div className="w-full aspect-[4/3] rounded-2xl border border-border/70 bg-card/80 backdrop-blur-xl p-8 flex flex-col justify-between shadow-2xl relative overflow-hidden">
              <div className="flex items-center justify-between text-xs font-mono text-muted-foreground border-b border-border/40 pb-4">
                <span className="flex items-center gap-2 font-bold text-foreground">
                  <Layers className="h-4 w-4 text-primary" />
                  Layer {features[activeFeature].number} Intelligence Engine
                </span>
                <span className="px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                  REAL-TIME SIMULATION
                </span>
              </div>

              <div className="my-auto flex items-center justify-center p-4">
                {(() => {
                  const VisualComponent = visuals[features[activeFeature].visual];
                  return VisualComponent ? <VisualComponent /> : null;
                })()}
              </div>

              <div className="text-xs font-mono text-muted-foreground border-t border-border/40 pt-4 flex items-center justify-between">
                <span>Status: Validated against CRS Payload</span>
                <span className="text-green-500 font-semibold">100% Deterministic</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
