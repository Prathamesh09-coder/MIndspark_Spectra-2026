"use client";

import { useState, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Shield, Menu, X, ArrowRight, GitBranch, Terminal } from "lucide-react";
import Link from "next/link";

const navLinks = [
  { name: "Architecture", href: "#features" },
  { name: "4-Layer Pipeline", href: "#how-it-works" },
  { name: "Remediation Engine", href: "#remediation" },
  { name: "Docker Verification", href: "#verification" },
];

export function Navigation() {
  const [isScrolled, setIsScrolled] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  useEffect(() => {
    const handleScroll = () => {
      setIsScrolled(window.scrollY > 20);
    };
    window.addEventListener("scroll", handleScroll);
    return () => window.removeEventListener("scroll", handleScroll);
  }, []);

  return (
    <header
      className={`fixed z-50 transition-all duration-500 ${
        isScrolled ? "top-4 left-4 right-4" : "top-0 left-0 right-0"
      }`}
    >
      <nav
        className={`mx-auto transition-all duration-500 ${
          isScrolled || isMobileMenuOpen
            ? "bg-background/85 backdrop-blur-xl border border-foreground/10 rounded-2xl shadow-lg max-w-[1250px]"
            : "bg-transparent max-w-[1400px]"
        }`}
      >
        <div
          className={`flex items-center justify-between transition-all duration-500 px-6 lg:px-8 ${
            isScrolled ? "h-14" : "h-20"
          }`}
        >
          {/* Logo */}
          <Link href="/" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-primary/10 border border-primary/30 flex items-center justify-center text-primary group-hover:scale-105 transition-transform">
              <Shield className="w-4 h-4" />
            </div>
            <div className="flex items-baseline gap-1.5">
              <span className={`font-display font-bold tracking-tight transition-all duration-500 ${isScrolled ? "text-xl" : "text-2xl"}`}>
                ChainGuard
              </span>
              <span className="text-[10px] font-mono text-primary font-semibold tracking-wider uppercase bg-primary/10 px-1.5 py-0.5 rounded border border-primary/20">
                v2.4
              </span>
            </div>
          </Link>

          {/* Desktop Navigation */}
          <div className="hidden md:flex items-center gap-10">
            {navLinks.map((link) => (
              <a
                key={link.name}
                href={link.href}
                className="text-sm font-medium text-foreground/75 hover:text-foreground transition-colors duration-300 relative group"
              >
                {link.name}
                <span className="absolute -bottom-1 left-0 w-0 h-px bg-primary transition-all duration-300 group-hover:w-full" />
              </a>
            ))}
          </div>

          {/* Desktop CTA */}
          <div className="hidden md:flex items-center gap-3">
            <Link
              href="/scans"
              className={`text-foreground/70 hover:text-foreground font-mono transition-all duration-500 ${isScrolled ? "text-xs" : "text-sm"}`}
            >
              Scans Ledger
            </Link>
            <Button
              size="sm"
              asChild
              className={`bg-primary hover:bg-primary/90 text-primary-foreground font-medium rounded-full shadow-sm transition-all duration-500 ${isScrolled ? "px-4 h-8 text-xs" : "px-6"}`}
            >
              <Link href="/dashboard" className="flex items-center gap-1.5">
                <span>Launch Console</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </Button>
          </div>

          {/* Mobile Menu Button */}
          <button
            onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
            className="md:hidden p-2 rounded-lg hover:bg-muted"
            aria-label="Toggle menu"
          >
            {isMobileMenuOpen ? (
              <X className="w-6 h-6" />
            ) : (
              <Menu className="w-6 h-6" />
            )}
          </button>
        </div>
      </nav>

      {/* Mobile Menu - Full Screen Overlay */}
      {isMobileMenuOpen && (
        <div className="md:hidden fixed inset-0 top-20 bg-background/95 backdrop-blur-2xl z-40 p-6 flex flex-col justify-between border-b border-border/60">
          <div className="space-y-4 pt-4">
            {navLinks.map((link) => (
              <a
                key={link.name}
                href={link.href}
                onClick={() => setIsMobileMenuOpen(false)}
                className="block text-xl font-display text-foreground hover:text-primary transition-colors py-2"
              >
                {link.name}
              </a>
            ))}
            <Link
              href="/scans"
              onClick={() => setIsMobileMenuOpen(false)}
              className="block text-xl font-display text-foreground hover:text-primary transition-colors py-2"
            >
              Scans Ledger
            </Link>
          </div>

          <div className="pt-6 border-t border-border/50">
            <Button asChild size="lg" className="w-full bg-primary text-primary-foreground rounded-xl">
              <Link href="/dashboard">Launch Security Console</Link>
            </Button>
          </div>
        </div>
      )}
    </header>
  );
}
