"use client";

import { useEffect, useRef, useState } from "react";
import { Terminal, ShieldCheck, GitBranch, Play, Cpu, CheckCircle2 } from "lucide-react";

const steps = [
  {
    number: "I",
    title: "Ingest & Graph Reachability",
    description: "Scan multi-ecosystem manifests (Angular 15 npm lockfile v2 + Java Maven). Generate canonical CycloneDX SBOMs and isolate true production exposures from 1,000+ build-time tools.",
    code: `// Member 1 & 2: SBOM & Reachability Analysis
const analysis = await chainguard.analyze({
  manifests: ["package-lock.json", "pom.xml"],
  reachabilityScope: "AST_HYDRATION",
  isolateDevToolchain: true
});

console.log(analysis.summary);
// ➔ 1,011 packages cataloged
// ➔ 85 total alerts | 8 true production risks
// ➔ Choke point: @angular/core@15.1.0`,
  },
  {
    number: "II",
    title: "Constraint-Aware Remediation",
    description: "Member 3 calculates the smallest SemVer perturbation. Major version jumps (Angular 15 -> 18) are flagged as BLOCKED_BY_CONSTRAINT requiring approval, while dev tools get safe in-range patches.",
    code: `// Member 3: Constraint Boundary Engine
const remediation = await chainguard.remediation.evaluate({
  findingId: "f-ang-core-01",
  targetPackage: "@angular/core",
  declaredRange: "^15.0.0"
});

console.log(remediation.status);
// ➔ "BLOCKED_BY_CONSTRAINT"
// ➔ Proposed: upgrade to ^18.2.0 (Constraint review needed)
// ➔ Dev-tools (lodash, semver): "READY_FOR_VERIFICATION"`,
  },
  {
    number: "III",
    title: "Docker Sandbox Verification",
    description: "Member 4 executes the proposed patch in an isolated hermetic Docker runner. Verifies build, executes unit tests, re-scans for zero regressions, and mints a cryptographic receipt.",
    code: `// Member 4: Hermetic Container Verification
const verification = await chainguard.verify({
  container: "chainguard-verification:py311",
  patch: remediation.fixPilot.proposedChange,
  testSuite: "pytest / karma / ng test"
});

console.log(verification.receipt);
// ➔ Status: "PASSED"
// ➔ SBOM Diff: CVE-2023-26119 REMOVED
// ➔ Tamper-Evident SHA256 Receipt Generated`,
  },
];

export function HowItWorksSection() {
  const [activeStep, setActiveStep] = useState(0);
  const [isVisible, setIsVisible] = useState(false);
  const sectionRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setIsVisible(true);
      },
      { threshold: 0.1 }
    );

    if (sectionRef.current) observer.observe(sectionRef.current);
    return () => observer.disconnect();
  }, []);

  return (
    <section
      id="how-it-works"
      ref={sectionRef}
      className="relative py-24 lg:py-32 bg-foreground text-background overflow-hidden"
    >
      {/* Diagonal lines pattern */}
      <div className="absolute inset-0 opacity-[0.03] pointer-events-none">
        <div
          className="absolute inset-0"
          style={{
            backgroundImage: `repeating-linear-gradient(
            -45deg,
            transparent,
            transparent 40px,
            currentColor 40px,
            currentColor 41px
          )`,
          }}
        />
      </div>

      <div className="relative z-10 max-w-[1400px] mx-auto px-6 lg:px-12">
        {/* Header */}
        <div className="mb-16 lg:mb-24">
          <span className="inline-flex items-center gap-3 text-sm font-mono text-background/50 mb-4">
            <span className="w-8 h-px bg-background/30" />
            End-to-End Remediation Pipeline
          </span>
          <h2
            className={`text-4xl lg:text-6xl font-display font-bold tracking-tight transition-all duration-700 ${
              isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
            }`}
          >
            From raw dependency alert
            <br />
            <span className="text-background/50 font-normal">to verified cryptographic proof.</span>
          </h2>
        </div>

        {/* Main content */}
        <div className="grid lg:grid-cols-2 gap-12 lg:gap-20 items-start">
          {/* Steps */}
          <div className="space-y-3">
            {steps.map((step, index) => (
              <button
                key={step.number}
                type="button"
                onClick={() => setActiveStep(index)}
                className={`w-full text-left p-6 rounded-2xl border transition-all duration-300 group ${
                  activeStep === index
                    ? "bg-background/10 border-background/30 shadow-lg"
                    : "bg-transparent border-background/10 opacity-50 hover:opacity-80"
                }`}
              >
                <div className="flex items-start gap-5">
                  <span className="font-mono text-sm font-bold text-background px-2.5 py-1 rounded bg-background/10 border border-background/20">
                    Step {step.number}
                  </span>
                  <div className="flex-1 space-y-1.5">
                    <h3 className="text-xl lg:text-2xl font-display font-semibold text-background group-hover:translate-x-1 transition-transform">
                      {step.title}
                    </h3>
                    <p className="text-sm text-background/70 leading-relaxed">
                      {step.description}
                    </p>
                  </div>
                </div>
              </button>
            ))}
          </div>

          {/* Interactive Code Terminal */}
          <div className="relative">
            <div className="rounded-2xl border border-background/20 bg-background/5 backdrop-blur-xl p-6 shadow-2xl font-mono text-xs overflow-hidden">
              <div className="flex items-center justify-between pb-4 mb-4 border-b border-background/10">
                <div className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-full bg-red-500/80" />
                  <span className="w-3 h-3 rounded-full bg-yellow-500/80" />
                  <span className="w-3 h-3 rounded-full bg-green-500/80" />
                  <span className="ml-2 text-background/40 text-[11px]">chainguard-pipeline.ts</span>
                </div>
                <div className="flex items-center gap-1 text-[11px] text-green-400">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Deterministic</span>
                </div>
              </div>

              <pre className="text-background/90 overflow-x-auto leading-relaxed whitespace-pre-wrap">
                <code>{steps[activeStep].code}</code>
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
