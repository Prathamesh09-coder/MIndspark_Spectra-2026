"use client";

import { useState, useRef } from "react";
import { useRouter } from "next/navigation";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  FolderGit2,
  FolderOpen,
  Upload,
  Loader2,
  CheckCircle2,
  AlertCircle,
  FileCode2,
  FileText,
} from "lucide-react";
import { createProject, uploadProject } from "@/lib/services";

export function AddProjectDialog() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<"folder" | "path">("folder");
  const [name, setName] = useState("");
  const [sourcePath, setSourcePath] = useState("sample-1");
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [detectedFolder, setDetectedFolder] = useState<string | null>(null);
  const [detectedManifests, setDetectedManifests] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  // Handle native folder selection from computer
  const handleFolderChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;

    const files = Array.from(fileList);
    setSelectedFiles(files);

    // Extract root folder name
    const firstRel = (files[0] as any).webkitRelativePath || files[0].name;
    const folderName = firstRel.split("/")[0] || "my-project";
    setDetectedFolder(folderName);
    if (!name.trim()) {
      setName(folderName);
    }

    // Inspect manifest files
    const manifestPatterns = [
      "requirements.txt",
      "package.json",
      "pom.xml",
      "go.mod",
      "cargo.toml",
      "gemfile",
      "build.gradle",
      "pyproject.toml",
    ];
    const foundManifests = files
      .map((f) => f.name.toLowerCase())
      .filter((n) => manifestPatterns.includes(n));
    setDetectedManifests(Array.from(new Set(foundManifests)));
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError("Please provide a project name.");
      return;
    }

    setLoading(true);
    setError(null);
    setSuccess(null);

    try {
      let project;
      if (mode === "folder" && selectedFiles.length > 0) {
        project = await uploadProject(name.trim(), selectedFiles);
      } else {
        if (!sourcePath.trim()) {
          setError("Please provide a project source directory or path.");
          setLoading(false);
          return;
        }
        project = await createProject(name.trim(), sourcePath.trim());
      }

      setSuccess(`Project "${project.name}" ingested successfully! Loading project workspace...`);
      setTimeout(() => {
        setOpen(false);
        router.refresh();
        router.push(`/dashboard/projects/${project.id}`);
      }, 900);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleOpenChange = (newOpen: boolean) => {
    if (!loading) {
      setOpen(newOpen);
      if (!newOpen) {
        setName("");
        setSourcePath("sample-1");
        setSelectedFiles([]);
        setDetectedFolder(null);
        setDetectedManifests([]);
        setError(null);
        setSuccess(null);
      }
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button>
          <FolderGit2 className="mr-2 h-4 w-4" />
          Add Project
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <FolderOpen className="h-5 w-5 text-primary" />
              Select & Ingest Project
            </DialogTitle>
            <DialogDescription>
              Select a project from your computer or specify a local directory. ChainGuard will register it into Member 1 inventory for full scanning, risk analysis, and verification.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 py-4">
            {error && (
              <div className="p-3 text-xs bg-destructive/10 border border-destructive/20 text-destructive rounded-md flex items-start gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            {success && (
              <div className="p-3 text-xs bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 dark:text-emerald-400 rounded-md flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>{success}</span>
              </div>
            )}

            {/* Ingestion Method Tabs */}
            <Tabs value={mode} onValueChange={(v) => setMode(v as any)} className="w-full">
              <TabsList className="grid grid-cols-2 w-full">
                <TabsTrigger value="folder" className="text-xs">
                  <FolderOpen className="h-3.5 w-3.5 mr-1.5" />
                  Select from Computer
                </TabsTrigger>
                <TabsTrigger value="path" className="text-xs">
                  <FileCode2 className="h-3.5 w-3.5 mr-1.5" />
                  Local Path / Preset
                </TabsTrigger>
              </TabsList>

              {/* Mode 1: Folder Picker from Computer */}
              <TabsContent value="folder" className="space-y-3 pt-2">
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={handleFolderChange}
                  // @ts-expect-error webkitdirectory is standard for folder pickers in Chromium/Firefox
                  webkitdirectory=""
                  directory=""
                  multiple
                  className="hidden"
                />

                <div
                  onClick={() => fileInputRef.current?.click()}
                  className="border-2 border-dashed border-border hover:border-primary/50 hover:bg-muted/30 transition-colors rounded-lg p-5 flex flex-col items-center justify-center cursor-pointer text-center group"
                >
                  <div className="p-3 rounded-full bg-primary/10 group-hover:bg-primary/20 transition-colors mb-2">
                    <Upload className="h-5 w-5 text-primary" />
                  </div>
                  <div className="text-xs font-semibold text-foreground">
                    Click to Browse & Select Project Folder
                  </div>
                  <p className="text-[11px] text-muted-foreground mt-1 max-w-xs">
                    Choose any folder on your computer containing source code and package manifests.
                  </p>
                </div>

                {detectedFolder && (
                  <div className="p-3 bg-muted/40 rounded-lg border text-xs space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-foreground flex items-center gap-1.5">
                        <FolderOpen className="h-4 w-4 text-primary" />
                        {detectedFolder}
                      </span>
                      <span className="text-[11px] text-muted-foreground font-mono">
                        {selectedFiles.length} file(s) loaded
                      </span>
                    </div>

                    {detectedManifests.length > 0 ? (
                      <div className="flex items-center gap-1.5 flex-wrap pt-1">
                        <span className="text-[10px] text-muted-foreground uppercase font-medium">
                          Manifests:
                        </span>
                        {detectedManifests.map((m, idx) => (
                          <Badge
                            key={idx}
                            variant="secondary"
                            className="text-[10px] font-mono bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border border-emerald-500/30"
                          >
                            <FileText className="h-3 w-3 mr-1" />
                            {m}
                          </Badge>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[11px] text-amber-600 dark:text-amber-400">
                        Notice: No standard manifest file found in root.
                      </p>
                    )}
                  </div>
                )}
              </TabsContent>

              {/* Mode 2: Local Path Entry */}
              <TabsContent value="path" className="space-y-3 pt-2">
                <div className="space-y-1.5">
                  <Label htmlFor="source-path" className="text-xs font-medium">
                    Local Directory Path
                  </Label>
                  <Input
                    id="source-path"
                    placeholder="e.g. sample-1 or C:\Projects\MyRepo"
                    value={sourcePath}
                    onChange={(e) => setSourcePath(e.target.value)}
                    disabled={loading}
                    className="font-mono text-xs"
                  />
                  <p className="text-[11px] text-muted-foreground">
                    Specify an absolute path on your system or relative to the workspace.
                  </p>
                </div>

                <div className="flex items-center gap-1.5 pt-1">
                  <span className="text-[11px] text-muted-foreground">Quick presets:</span>
                  <button
                    type="button"
                    onClick={() => {
                      setSourcePath("sample-1");
                      if (!name) setName("sample-1");
                    }}
                    className="text-[11px] font-mono px-2 py-0.5 rounded bg-muted hover:bg-muted/80 border text-foreground transition-colors"
                  >
                    sample-1
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSourcePath("chainguard/tests/fixtures/small_project");
                      if (!name) setName("small-project");
                    }}
                    className="text-[11px] font-mono px-2 py-0.5 rounded bg-muted hover:bg-muted/80 border text-foreground transition-colors"
                  >
                    small_project
                  </button>
                </div>
              </TabsContent>
            </Tabs>

            {/* Project Name Field */}
            <div className="space-y-1.5 pt-1">
              <Label htmlFor="project-name" className="text-xs font-medium">
                Project Name
              </Label>
              <Input
                id="project-name"
                placeholder="e.g. My App"
                value={name}
                onChange={(e) => setName(e.target.value)}
                disabled={loading}
                className="text-xs"
              />
            </div>
          </div>

          <DialogFooter className="flex items-center gap-2 justify-end">
            <Button
              type="button"
              variant="outline"
              onClick={() => handleOpenChange(false)}
              disabled={loading}
              size="sm"
              className="text-xs"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              disabled={loading || (mode === "folder" ? selectedFiles.length === 0 : (!name.trim() || !sourcePath.trim()))}
              size="sm"
              className="text-xs font-medium"
            >
              {loading ? (
                <>
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" />
                  Ingesting with Member 1...
                </>
              ) : (
                "Ingest & Open Project"
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
