"use client";

import { useEffect, useState, useRef } from "react";
import { ShieldCheck, BarChart3, Lock, Cpu } from "lucide-react";

function AnimatedCounter({ end, suffix = "", prefix = "" }: { end: number; suffix?: string; prefix?: string }) {
  const [count, setCount] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const [hasAnimated, setHasAnimated] = useState(false);

  useEffect(() => {
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting && !hasAnimated) {
          setHasAnimated(true);
          const duration = 1800;
          const startTime = performance.now();

          const animate = (currentTime: number) => {
            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3);
            setCount(Math.floor(eased * end));

            if (progress < 1) {
              requestAnimationFrame(animate);
            }
          };

          requestAnimationFrame(animate);
        }
      },
      { threshold: 0.5 }
    );

    if (ref.current) observer.observe(ref.current);
    return () => observer.disconnect();
  }, [end, hasAnimated]);

  return (
    <div ref={ref} className="text-5xl lg:text-7xl font-display font-bold tracking-tight text-primary">
      {prefix}{count.toLocaleString()}{suffix}
    </div>
  );
}

const metrics = [
  {
    value: 85,
    suffix: "",
    prefix: "",
    label: "Measured CVE Findings",
    sublabel: "4 Critical, 47 High, 25 Moderate, 9 Low",
  },
  {
    value: 90,
    suffix: "%",
    prefix: "",
    label: "Alert Noise Reduction",
    sublabel: "Pruning ~1,000 dev-only build tools",
  },
  {
    value: 1011,
    suffix: "",
    prefix: "",
    label: "Packages Cataloged in SBOM",
    sublabel: "CycloneDX PURLs & lockfile v2 dependencies",
  },
  {
    value: 100,
    suffix: "%",
    prefix: "",
    label: "Hermetic Docker Verification",
    sublabel: "Tested against test suites & rescan diffs",
  },
];

export function MetricsSection() {
  const [isVisible, setIsVisible] = useState(false);
  const sectionRef = useRef<HTMLElement>(null);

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
    <section ref={sectionRef} className="relative py-24 lg:py-32 border-y border-border/40 bg-muted/10">
      <div className="max-w-[1400px] mx-auto px-6 lg:px-12">
        {/* Section Header */}
        <div className="flex flex-col lg:flex-row lg:items-end justify-between mb-16 lg:mb-20 gap-8">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-xs font-mono text-primary mb-4">
              <BarChart3 className="w-3.5 h-3.5" />
              Empirical Platform Benchmarks
            </div>
            <h2
              className={`text-3xl lg:text-5xl font-display font-bold tracking-tight transition-all duration-700 ${
                isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
              }`}
            >
              Measured results from real enterprise repositories.
            </h2>
          </div>
          <p className="text-sm font-mono text-muted-foreground max-w-md">
            Benchmarked against the Complaint Redressal System multi-tier payload (Angular 15 frontend + Spring Boot 2.7.7 backend).
          </p>
        </div>

        {/* Metrics Grid */}
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-8">
          {metrics.map((metric, index) => (
            <div
              key={index}
              className="p-6 rounded-2xl border border-border/60 bg-card/60 backdrop-blur-md space-y-3"
            >
              <AnimatedCounter
                end={metric.value}
                suffix={metric.suffix}
                prefix={metric.prefix}
              />
              <div className="space-y-1">
                <div className="text-sm font-semibold text-foreground">
                  {metric.label}
                </div>
                <div className="text-xs text-muted-foreground font-mono">
                  {metric.sublabel}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
