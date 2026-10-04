"use client";

import { useState, useEffect, useRef } from "react";
import { Copy, Check, Terminal, Shield, FileCode2, Cpu, Play } from "lucide-react";

const codeExamples = [
  {
    label: "CLI Scan",
    code: `# Run ChainGuard SBOM and reachability scan
python run_scan.py --project-path ./CRS-Project --ecosystems npm,maven

# Output:
# [M1] Ingesting package-lock.json & pom.xml... 1,011 packages found.
# [M2] Graph reachability completed: 85 CVEs mapped, @angular/core choke point.`,
  },
  {
    label: "Remediation",
    code: `import { apiClient } from "@/lib/api-client";

// Generate Member 3 candidate fixes with constraint checks
const candidateFixes = await apiClient.remediation.generateCandidates({
  project_path: "./CRS-Frontend",
  findings: [coreFinding],
});

console.log(candidateFixes.candidates[0]);
// Status: "BLOCKED_BY_CONSTRAINT"
// Strategy: "MAJOR_UPGRADE" (^15.0.0 -> ^18.2.0)`,
  },
  {
    label: "Verification Sandbox",
    code: `# Execute verification runner in isolated Docker container
docker run --rm -v $(pwd):/workspace chainguard-verification:py311 \\
  pytest /workspace/tests --verify-patch

# Output:
# ================== 15 passed in 1.42s ==================
# Cryptographic Receipt: sha256:d8c5... Verified.`,
  },
];

const features = [
  {
    title: "Multi-Ecosystem",
    description: "Supports npm lockfile v2, Maven pom.xml, PyPI, and CycloneDX 1.5.",
  },
  {
    title: "Constraint-Aware",
    description: "Respects declared SemVer constraints; flags breaking major jumps.",
  },
  {
    title: "Hermetic Docker",
    description: "Isolated runner containers guarantee zero host contamination.",
  },
  {
    title: "Cryptographic Diff",
    description: "Tamper-evident before/after SBOM diffs signed with SHA-256.",
  },
];

export function DevelopersSection() {
  const [activeTab, setActiveTab] = useState(0);
  const [copied, setCopied] = useState(false);
  const [isVisible, setIsVisible] = useState(false);
  const sectionRef = useRef<HTMLElement>(null);

  const handleCopy = () => {
    navigator.clipboard.writeText(codeExamples[activeTab].code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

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
    <section id="developers" ref={sectionRef} className="relative py-24 lg:py-32 border-t border-border/40">
      <div className="max-w-[1400px] mx-auto px-6 lg:px-12">
        {/* Section Header */}
        <div className="mb-16 lg:mb-20">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-xs font-mono text-primary mb-4">
            <Terminal className="w-3.5 h-3.5" />
            Developer & CI/CD Integration
          </div>
          <h2
            className={`text-3xl lg:text-5xl font-display font-bold tracking-tight transition-all duration-700 ${
              isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
            }`}
          >
            Built for security engineers.
            <br />
            <span className="text-muted-foreground font-normal">Automated in your CI/CD pipeline.</span>
          </h2>
        </div>

        <div className="grid lg:grid-cols-12 gap-8 lg:gap-12 items-start">
          {/* Features */}
          <div className="lg:col-span-5 space-y-4">
            <p className="text-muted-foreground text-sm leading-relaxed mb-6">
              ChainGuard integrates directly into GitHub Actions, GitLab CI, or local terminal workflows. Catch vulnerable dependencies, model blast radiuses, and test patches automatically before pull requests merge.
            </p>
            <div className="grid sm:grid-cols-2 gap-4">
              {features.map((f, i) => (
                <div key={i} className="p-4 rounded-xl border border-border/60 bg-muted/20 space-y-1">
                  <div className="text-xs font-bold font-mono text-primary">{f.title}</div>
                  <div className="text-xs text-muted-foreground">{f.description}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Interactive Code Box */}
          <div className="lg:col-span-7">
            <div className="rounded-2xl border border-border/80 bg-card shadow-xl overflow-hidden font-mono text-xs">
              {/* Tab Bar */}
              <div className="flex items-center justify-between px-4 py-3 border-b border-border/60 bg-muted/30">
                <div className="flex items-center gap-2">
                  {codeExamples.map((ex, idx) => (
                    <button
                      key={idx}
                      onClick={() => setActiveTab(idx)}
                      className={`px-3 py-1 rounded-md text-xs font-medium transition-colors ${
                        activeTab === idx
                          ? "bg-background text-foreground shadow-sm border border-border/60"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {ex.label}
                    </button>
                  ))}
                </div>

                <button
                  onClick={handleCopy}
                  className="p-1.5 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
                  title="Copy code"
                >
                  {copied ? <Check className="h-4 w-4 text-green-500" /> : <Copy className="h-4 w-4" />}
                </button>
              </div>

              {/* Code Content */}
              <div className="p-5 overflow-x-auto bg-card/80 leading-relaxed text-foreground/90">
                <pre>
                  <code>{codeExamples[activeTab].code}</code>
                </pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
