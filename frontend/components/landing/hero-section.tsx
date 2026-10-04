"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { ArrowRight, ShieldCheck, Cpu, Terminal, Play, CheckCircle2, GitBranch } from "lucide-react";
import { AnimatedSphere } from "./animated-sphere";
import Link from "next/link";

const words = ["prioritize", "remediate", "verify", "secure"];

export function HeroSection() {
  const [isVisible, setIsVisible] = useState(false);
  const [wordIndex, setWordIndex] = useState(0);

  useEffect(() => {
    setIsVisible(true);
  }, []);

  useEffect(() => {
    const interval = setInterval(() => {
      setWordIndex((prev) => (prev + 1) % words.length);
    }, 2500);
    return () => clearInterval(interval);
  }, []);

  return (
    <section className="relative min-h-screen flex flex-col justify-center overflow-hidden pt-20">
      {/* Animated sphere background */}
      <div className="absolute right-0 top-1/2 -translate-y-1/2 w-[600px] h-[600px] lg:w-[800px] lg:h-[800px] opacity-35 pointer-events-none">
        <AnimatedSphere />
      </div>

      {/* Subtle grid lines */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none opacity-20">
        {[...Array(8)].map((_, i) => (
          <div
            key={`h-${i}`}
            className="absolute h-px bg-foreground/10"
            style={{
              top: `${12.5 * (i + 1)}%`,
              left: 0,
              right: 0,
            }}
          />
        ))}
        {[...Array(12)].map((_, i) => (
          <div
            key={`v-${i}`}
            className="absolute w-px bg-foreground/10"
            style={{
              left: `${8.33 * (i + 1)}%`,
              top: 0,
              bottom: 0,
            }}
          />
        ))}
      </div>

      <div className="relative z-10 max-w-[1400px] mx-auto px-6 lg:px-12 py-24 lg:py-32">
        {/* Eyebrow */}
        <div
          className={`mb-6 transition-all duration-700 ${
            isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
          }`}
        >
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-primary/30 bg-primary/10 text-xs font-mono text-primary">
            <span className="w-2 h-2 rounded-full bg-primary animate-pulse" />
            End-to-End Supply Chain Intelligence Platform
          </div>
        </div>

        {/* Main headline */}
        <div className="mb-10">
          <h1
            className={`text-[clamp(2.5rem,7.5vw,6.5rem)] font-display font-bold leading-[0.95] tracking-tight transition-all duration-1000 ${
              isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-8"
            }`}
          >
            <span className="block text-foreground">Supply chain security</span>
            <span className="block mt-2">
              engineered to{" "}
              <span className="relative inline-block text-primary">
                <span key={wordIndex} className="inline-flex">
                  {words[wordIndex].split("").map((char, i) => (
                    <span
                      key={`${wordIndex}-${i}`}
                      className="inline-block animate-char-in"
                      style={{
                        animationDelay: `${i * 45}ms`,
                      }}
                    >
                      {char}
                    </span>
                  ))}
                </span>
                <span className="absolute -bottom-1 left-0 right-0 h-2.5 bg-primary/20 rounded" />
              </span>
            </span>
          </h1>
        </div>

        {/* Description & CTAs */}
        <div className="grid lg:grid-cols-12 gap-8 lg:gap-16 items-start">
          <div className="lg:col-span-7 space-y-6">
            <p
              className={`text-lg lg:text-xl text-muted-foreground leading-relaxed transition-all duration-700 delay-200 ${
                isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
              }`}
            >
              Don't drown in hundreds of false alerts. ChainGuard parses multi-ecosystem SBOMs, isolates unreachable build toolchains, pinpoints architectural choke points like <code className="font-mono text-foreground font-semibold px-1 py-0.5 rounded bg-muted">@angular/core</code>, and mathematically verifies fixes in hermetic Docker sandboxes.
            </p>

            <div
              className={`flex flex-wrap items-center gap-4 transition-all duration-700 delay-300 ${
                isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4"
              }`}
            >
              <Button
                size="lg"
                asChild
                className="bg-primary hover:bg-primary/90 text-primary-foreground px-8 h-12 text-sm font-semibold rounded-full shadow-lg group"
              >
                <Link href="/dashboard" className="flex items-center gap-2">
                  <span>Launch Security Console</span>
                  <ArrowRight className="w-4 h-4 transition-transform group-hover:translate-x-1" />
                </Link>
              </Button>
              <Button
                size="lg"
                variant="outline"
                asChild
                className="h-12 px-6 text-sm rounded-full border-border/80 hover:bg-muted/40 font-mono"
              >
                <Link href="/scans">View Scans & Evidence</Link>
              </Button>
            </div>
          </div>

          {/* Mini Live Architecture Callout Card */}
          <div
            className={`lg:col-span-5 p-5 rounded-2xl border border-border/80 bg-card/60 backdrop-blur-md shadow-xl text-xs font-mono space-y-3.5 transition-all duration-700 delay-400 ${
              isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-6"
            }`}
          >
            <div className="flex items-center justify-between border-b border-border/50 pb-2.5">
              <span className="text-muted-foreground flex items-center gap-1.5">
                <Terminal className="h-3.5 w-3.5 text-primary" />
                Live Demo Payload Analysis
              </span>
              <span className="text-green-500 flex items-center gap-1">
                <CheckCircle2 className="h-3 w-3" /> Active
              </span>
            </div>

            <div className="space-y-2">
              <div className="flex justify-between items-center text-muted-foreground">
                <span>Target App:</span>
                <span className="text-foreground font-semibold">Complaint Redressal System</span>
              </div>
              <div className="flex justify-between items-center text-muted-foreground">
                <span>Ecosystems:</span>
                <span className="text-primary">npm (Angular 15) + Maven (Java 17)</span>
              </div>
              <div className="flex justify-between items-center text-muted-foreground">
                <span>Total Findings:</span>
                <span className="text-destructive font-bold">85 (8 Production Core)</span>
              </div>
              <div className="flex justify-between items-center text-muted-foreground">
                <span>Noise Filtering:</span>
                <span className="text-amber-500 font-semibold">~1,000 Dev Toolchain Isolated</span>
              </div>
              <div className="flex justify-between items-center text-muted-foreground">
                <span>Verification State:</span>
                <span className="text-green-500 font-semibold">Docker Hermetic Verified</span>
              </div>
            </div>

            <div className="pt-2 border-t border-border/40 flex items-center justify-between text-[11px]">
              <span className="text-muted-foreground">Architecture Choke Point:</span>
              <span className="text-primary font-bold">@angular/core</span>
            </div>
          </div>
        </div>
      </div>

      {/* Stats marquee */}
      <div
        className={`mt-auto mb-12 transition-all duration-700 delay-500 ${
          isVisible ? "opacity-100" : "opacity-0"
        }`}
      >
        <div className="flex gap-12 marquee whitespace-nowrap py-4 border-y border-border/40 bg-muted/20">
          {[...Array(2)].map((_, i) => (
            <div key={i} className="flex gap-14">
              {[
                { value: "90%", label: "Noise Reduction", note: "DEV TOOLCHAIN ISOLATION" },
                { value: "1,011", label: "Packages Cataloged", note: "CYCLONEDX SBOM" },
                { value: "100%", label: "Hermetic Sandbox", note: "DOCKER RUNNER" },
                { value: "0", label: "Silent Breaking Bugs", note: "CONSTRAINT ENGINE" },
                { value: "85 -> 8", label: "Prioritized Focus", note: "ATTACK PATHS" },
              ].map((stat, sIdx) => (
                <div key={`${stat.note}-${sIdx}-${i}`} className="flex items-baseline gap-3.5">
                  <span className="text-3xl lg:text-4xl font-display font-bold text-primary">{stat.value}</span>
                  <span className="text-xs text-muted-foreground font-sans">
                    <span className="font-semibold text-foreground">{stat.label}</span>
                    <span className="block font-mono text-[10px] text-muted-foreground/80 mt-0.5">{stat.note}</span>
                  </span>
                </div>
              ))}
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
