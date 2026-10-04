"use client";

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { ArrowRight, ShieldCheck, Play } from "lucide-react";
import { AnimatedTetrahedron } from "./animated-tetrahedron";
import Link from "next/link";

export function CtaSection() {
  const [isVisible, setIsVisible] = useState(false);
  const sectionRef = useRef<HTMLDivElement>(null);
  const [mousePosition, setMousePosition] = useState({ x: 0, y: 0 });

  useEffect(() => {
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setIsVisible(true);
      },
      { threshold: 0.2 }
    );

    if (sectionRef.current) observer.observe(sectionRef.current);
    return () => observer.disconnect();
  }, []);

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    setMousePosition({
      x: ((e.clientX - rect.left) / rect.width) * 100,
      y: ((e.clientY - rect.top) / rect.height) * 100,
    });
  };

  return (
    <section ref={sectionRef} className="relative py-24 lg:py-32 overflow-hidden">
      <div className="max-w-[1400px] mx-auto px-6 lg:px-12">
        <div
          className={`relative border border-primary/40 rounded-3xl bg-card/60 backdrop-blur-xl shadow-2xl transition-all duration-1000 overflow-hidden ${
            isVisible ? "opacity-100 translate-y-0" : "opacity-0 translate-y-8"
          }`}
          onMouseMove={handleMouseMove}
        >
          {/* Spotlight effect */}
          <div
            className="absolute inset-0 opacity-15 pointer-events-none transition-opacity duration-300"
            style={{
              background: `radial-gradient(600px circle at ${mousePosition.x}% ${mousePosition.y}%, rgba(var(--primary),0.3), transparent 40%)`,
            }}
          />

          <div className="relative z-10 px-8 lg:px-16 py-16 lg:py-24">
            <div className="flex flex-col lg:flex-row items-center justify-between gap-12">
              {/* Left content */}
              <div className="flex-1">
                <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 text-xs font-mono text-primary mb-6">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Ready to Secure Your Supply Chain?
                </div>

                <h2 className="text-4xl lg:text-6xl font-display font-bold tracking-tight mb-6 leading-[0.95] text-foreground">
                  Transform 85 alerts into
                  <br />
                  <span className="text-primary font-bold">8 verified, tested fixes.</span>
                </h2>

                <p className="text-lg text-muted-foreground mb-10 leading-relaxed max-w-xl">
                  Test your repository against automated reachability graphs, choke point bottleneck isolation, and hermetic Docker sandbox verification today.
                </p>

                <div className="flex flex-col sm:flex-row items-start gap-4">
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
                    <Link href="/scans">Inspect Scans Ledger</Link>
                  </Button>
                </div>

                <p className="text-xs text-muted-foreground mt-8 font-mono">
                  Autonomous CI/CD Ready • Zero Host Contamination • Cryptographic Proof
                </p>
              </div>

              {/* Right animation */}
              <div className="hidden lg:flex items-center justify-center w-[450px] h-[450px] -mr-12">
                <AnimatedTetrahedron />
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
