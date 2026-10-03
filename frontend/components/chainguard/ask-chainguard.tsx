"use client";

import { useState } from "react";
import { AskChainGuardResponse, AIValidationState } from "@/lib/mock-data";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { askChainGuard } from "@/lib/services";
import {
  Sparkles,
  Search,
  CheckCircle2,
  AlertTriangle,
  HelpCircle,
  XCircle,
  FileCheck,
  AlertOctagon,
  ArrowRight
} from "lucide-react";

interface AskChainGuardProps {
  findingId: string;
  initialAnalysis?: AskChainGuardResponse | null;
  onViewEvidence?: (evidenceId: string) => void;
}

export function AskChainGuard({
  findingId,
  initialAnalysis = null,
  onViewEvidence
}: AskChainGuardProps) {
  const [question, setQuestion] = useState("");
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState<AskChainGuardResponse | null>(initialAnalysis);

  const suggestedQuestions = [
    "Why is this vulnerability risky?",
    "Is this vulnerability reachable?",
    "What evidence supports this finding?",
    "Show the attack path.",
    "What components are in the blast radius?"
  ];

  const handleAsk = async (queryToAsk?: string) => {
    const q = (queryToAsk || question).trim();
    if (!q) return;
    setLoading(true);
    try {
      const res = await askChainGuard(findingId, q);
      setResponse(res);
      if (queryToAsk) setQuestion(queryToAsk);
    } catch {
      // In case of error
    } finally {
      setLoading(false);
    }
  };

  const getValidationBadge = (state: AIValidationState) => {
    switch (state) {
      case "VALIDATED":
        return (
          <Badge
            variant="outline"
            className="text-green-500 border-green-500/50 bg-green-500/10 font-mono text-[11px] flex items-center gap-1"
          >
            <CheckCircle2 className="h-3 w-3" />
            VALIDATED
          </Badge>
        );
      case "PARTIALLY_VALIDATED":
        return (
          <Badge
            variant="outline"
            className="text-yellow-500 border-yellow-500/50 bg-yellow-500/10 font-mono text-[11px] flex items-center gap-1"
          >
            <AlertTriangle className="h-3 w-3" />
            PARTIALLY VALIDATED
          </Badge>
        );
      case "NEEDS_VERIFICATION":
        return (
          <Badge
            variant="outline"
            className="text-amber-500 border-amber-500/50 bg-amber-500/10 font-mono text-[11px] flex items-center gap-1"
          >
            <HelpCircle className="h-3 w-3" />
            NEEDS VERIFICATION
          </Badge>
        );
      case "UNSUPPORTED":
      default:
        return (
          <Badge
            variant="destructive"
            className="font-mono text-[11px] flex items-center gap-1"
          >
            <XCircle className="h-3 w-3" />
            UNSUPPORTED
          </Badge>
        );
    }
  };

  return (
    <Card className="border border-border/80 bg-card/60">
      <CardHeader className="pb-3 border-b border-border/50">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm font-semibold flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-primary" />
            Ask ChainGuard
          </CardTitle>
          <span className="text-[11px] font-mono text-muted-foreground bg-muted/60 px-2 py-0.5 rounded">
            Vectorless RAG + Validated LLM
          </span>
        </div>
        <CardDescription className="text-xs">
          Query evidence-grounded security reasoning with second-pass deterministic claim validation.
        </CardDescription>
      </CardHeader>

      <CardContent className="p-4 space-y-4">
        {/* Suggested Queries */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
            Suggested Analysis Queries:
          </div>
          <div className="flex flex-wrap gap-1.5">
            {suggestedQuestions.map((sq, i) => (
              <button
                key={i}
                type="button"
                onClick={() => handleAsk(sq)}
                disabled={loading}
                className="text-xs px-2.5 py-1 rounded bg-muted/70 hover:bg-muted text-muted-foreground hover:text-foreground border border-border/50 transition-colors text-left"
              >
                {sq}
              </button>
            ))}
          </div>
        </div>

        {/* Input Bar */}
        <div className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              type="text"
              placeholder="Ask about reachability, risk, attack paths, or blast radius..."
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleAsk()}
              disabled={loading}
              className="pl-8 h-8 text-xs font-sans"
            />
          </div>
          <Button
            size="sm"
            onClick={() => handleAsk()}
            disabled={loading || !question.trim()}
            className="h-8 text-xs shrink-0"
          >
            {loading ? "Analyzing..." : "Ask"}
          </Button>
        </div>

        {/* AI Answer & Validation Container */}
        {response ? (
          <div className="space-y-3 pt-2 border-t border-border/50">
            {/* Header / Query context */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
                <ArrowRight className="h-3.5 w-3.5 text-primary shrink-0" />
                <span>{response.question}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-muted-foreground">Validation State:</span>
                {getValidationBadge(response.validationState)}
              </div>
            </div>

            {/* Answer body */}
            <div className="p-3 bg-muted/30 rounded-md border border-border/60 text-xs text-foreground/90 leading-relaxed">
              {response.answer}
            </div>

            {/* Supporting Evidence references */}
            {response.evidenceReferences && response.evidenceReferences.length > 0 && (
              <div className="space-y-1">
                <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider flex items-center gap-1">
                  <FileCheck className="h-3 w-3 text-primary" />
                  Corroborating Evidence Grounding:
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {response.evidenceReferences.map((ref, idx) => (
                    <span
                      key={idx}
                      onClick={() => onViewEvidence && onViewEvidence(ref)}
                      className="font-mono text-[11px] bg-muted/60 text-foreground px-2 py-0.5 rounded border border-border/70 select-all hover:border-primary/50 cursor-pointer"
                      title="Authoritative Evidence Reference"
                    >
                      {ref}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Unknowns / Limitations section (Preserves Uncertainty) */}
            {response.unknowns && response.unknowns.length > 0 && (
              <div className="p-2.5 bg-amber-500/5 rounded border border-amber-500/20 text-xs text-muted-foreground space-y-1">
                <div className="font-medium text-[11px] text-amber-600 dark:text-amber-400 flex items-center gap-1">
                  <AlertOctagon className="h-3 w-3" />
                  Explicit Unknowns & Evidence Boundaries:
                </div>
                <ul className="space-y-0.5 pl-3 list-disc text-[11px]">
                  {response.unknowns.map((unk, i) => (
                    <li key={i}>{unk}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <div className="text-center py-4 text-xs text-muted-foreground">
            Ask a question above or click a suggested query to consult Member 2 intelligence.
          </div>
        )}
      </CardContent>
    </Card>
  );
}
