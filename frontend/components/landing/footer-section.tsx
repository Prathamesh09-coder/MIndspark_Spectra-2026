"use client";

import { Shield, ArrowUpRight } from "lucide-react";
import { AnimatedWave } from "./animated-wave";
import Link from "next/link";

const footerLinks = {
  Platform: [
    { name: "Security Dashboard", href: "/dashboard" },
    { name: "Scans Ledger", href: "/scans" },
    { name: "Findings Matrix", href: "/findings" },
    { name: "Docker Verification", href: "/verification" },
  ],
  Architecture: [
    { name: "Layer 1: SBOM Ingestion", href: "#features" },
    { name: "Layer 2: Reachability Graph", href: "#features" },
    { name: "Layer 3: Member 3 Engine", href: "#remediation" },
    { name: "Layer 4: Member 4 Sandbox", href: "#verification" },
  ],
  Documentation: [
    { name: "OWASP dep-scan", href: "https://github.com/owasp-dep-scan/dep-scan" },
    { name: "CycloneDX Spec", href: "https://cyclonedx.org" },
    { name: "SemVer Impact", href: "#developers" },
  ],
};

export function FooterSection() {
  return (
    <footer className="relative border-t border-border/40 bg-card/30">
      {/* Animated wave background */}
      <div className="absolute inset-0 h-64 opacity-15 pointer-events-none overflow-hidden">
        <AnimatedWave />
      </div>

      <div className="relative z-10 max-w-[1400px] mx-auto px-6 lg:px-12">
        {/* Main Footer */}
        <div className="py-16 lg:py-20">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-10">
            {/* Brand Column */}
            <div className="col-span-2 space-y-4">
              <Link href="/" className="inline-flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-primary/10 border border-primary/30 flex items-center justify-center text-primary">
                  <Shield className="w-4 h-4" />
                </div>
                <span className="text-2xl font-display font-bold">ChainGuard</span>
              </Link>

              <p className="text-muted-foreground text-xs leading-relaxed max-w-sm">
                End-to-End Supply Chain Security & Remediation Intelligence Platform. Prioritize reachable risks, isolate choke points, and verify patches in hermetic Docker containers.
              </p>

              <div className="text-[11px] font-mono text-muted-foreground">
                Complaint Redressal System • Member 1 to 4 Pipeline
              </div>
            </div>

            {/* Link Columns */}
            {Object.entries(footerLinks).map(([title, links]) => (
              <div key={title} className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-foreground font-mono">{title}</h3>
                <ul className="space-y-2 text-xs">
                  {links.map((link) => (
                    <li key={link.name}>
                      <Link
                        href={link.href}
                        className="text-muted-foreground hover:text-primary transition-colors inline-flex items-center gap-1 group"
                      >
                        {link.name}
                        <ArrowUpRight className="w-3 h-3 opacity-0 -translate-x-1 group-hover:opacity-100 group-hover:translate-x-0 transition-all" />
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>

        {/* Bottom Bar */}
        <div className="py-6 border-t border-border/40 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-muted-foreground font-mono">
          <div>
            © {new Date().getFullYear()} ChainGuard Intelligence Platform. Built for Spectra 2026.
          </div>
          <div className="flex gap-4">
            <span>Hermetic Execution</span>
            <span>•</span>
            <span>CycloneDX 1.5</span>
            <span>•</span>
            <span>Docker Verified</span>
          </div>
        </div>
      </div>
    </footer>
  );
}
