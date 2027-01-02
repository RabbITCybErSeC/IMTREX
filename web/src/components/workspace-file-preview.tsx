"use client";

import * as React from "react";

import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

import { Spinner } from "@/components/ui/spinner";
import { en } from "@/i18n/en";
import { auth } from "@/lib/auth";
import type { WorkspaceFile } from "@/lib/types";

const TAIL_BYTES = 256 * 1024;
const LARGE_FILE_BYTES = 2 * 1024 * 1024;
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const PLAIN_CHAR_LIMIT = 200_000;
const PLAIN_LINE_LIMIT = 5_000;

const RASTER_IMAGE_EXTENSIONS = new Set(["png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "avif"]);

type PreviewLanguage = "json" | "html" | "xml" | "text";

function extensionOf(path: string): string {
  const name = path.split("/").pop() ?? path;
  const dot = name.lastIndexOf(".");
  if (dot < 0) {
    return "";
  }
  return name.slice(dot + 1).toLowerCase();
}

function isSvgPath(path: string): boolean {
  return extensionOf(path.split("?")[0]) === "svg";
}

function previewLanguageFor(path: string): PreviewLanguage {
  const extension = extensionOf(path);
  if (extension === "json") {
    return "json";
  }
  if (extension === "html" || extension === "htm") {
    return "html";
  }
  if (extension === "xml" || extension === "svg") {
    return "xml";
  }
  return "text";
}

function isMarkdownPath(path: string): boolean {
  const extension = extensionOf(path);
  return extension === "md" || extension === "markdown";
}

function isRasterImagePath(path: string): boolean {
  return RASTER_IMAGE_EXTENSIONS.has(extensionOf(path));
}

function authHeaders(): Record<string, string> {
  if (typeof window === "undefined") {
    return {};
  }
  const token = auth.getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function safeMarkdownImageSource(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("//")) {
    return null;
  }
  if (!trimmed.startsWith("/")) {
    return null;
  }
  try {
    const url = new URL(trimmed, window.location.origin);
    if (url.origin !== window.location.origin) {
      return null;
    }
    if (!url.pathname.startsWith("/api/") && !url.pathname.startsWith("/uploads/")) {
      return null;
    }
    if (isSvgPath(url.pathname) || isSvgPath(url.searchParams.get("path") ?? "")) {
      return null;
    }
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return null;
  }
}

const markdownComponents: Components = {
  h1: ({ node, ...props }) => <div className="mt-3 font-semibold text-base" {...props} />,
  h2: ({ node, ...props }) => <div className="mt-2.5 font-semibold text-sm" {...props} />,
  h3: ({ node, ...props }) => <div className="mt-2 font-medium text-sm" {...props} />,
  h4: ({ node, ...props }) => <div className="mt-2 font-medium text-sm" {...props} />,
  p: ({ node, ...props }) => <p className="leading-relaxed" {...props} />,
  ul: ({ node, ...props }) => <ul className="my-1 list-disc space-y-0.5 pl-5" {...props} />,
  ol: ({ node, ...props }) => <ol className="my-1 list-decimal space-y-0.5 pl-5" {...props} />,
  strong: ({ node, ...props }) => <strong className="font-semibold" {...props} />,
  a: ({ node, href, children, ...props }) => {
    const raw = typeof href === "string" ? href.trim() : "";
    if (/^https?:\/\//i.test(raw) || raw.startsWith("/") || raw.startsWith("#")) {
      const external = /^https?:\/\//i.test(raw);
      return (
        <a
          className="text-primary underline underline-offset-2"
          href={raw}
          target={external ? "_blank" : undefined}
          rel={external ? "noreferrer noopener" : undefined}
          {...props}
        >
          {children}
        </a>
      );
    }
    return <span>{children}</span>;
  },
  img: ({ node, src, alt, ...props }) => {
    const raw = typeof src === "string" ? src : "";
    const label = typeof alt === "string" && alt ? alt : "Image";
    const safeSource = safeMarkdownImageSource(raw);
    if (!safeSource) {
      return <span className="text-muted-foreground text-xs">{label}</span>;
    }
    return <img src={safeSource} alt={label} loading="lazy" className="max-w-full rounded" {...props} />;
  },
  hr: () => <hr className="my-2 border-border" />,
  blockquote: ({ node, ...props }) => (
    <blockquote className="my-1 border-border border-l-2 pl-2.5 text-muted-foreground" {...props} />
  ),
  pre: ({ node, ...props }) => (
    <pre className="my-1.5 overflow-auto rounded-md bg-muted/70 p-2.5 text-xs leading-relaxed" {...props} />
  ),
  code: ({ node, className, children, ...props }) => (
    <code className={`rounded bg-muted px-1 py-0.5 font-mono text-[0.85em] ${className ?? ""}`} {...props}>
      {children}
    </code>
  ),
  table: ({ node, ...props }) => (
    <div className="my-1.5 overflow-x-auto">
      <table className="w-full border-collapse text-xs" {...props} />
    </div>
  ),
  th: ({ node, ...props }) => (
    <th className="border border-border bg-muted/60 px-2 py-1 text-left font-medium" {...props} />
  ),
  td: ({ node, ...props }) => <td className="border border-border px-2 py-1 align-top" {...props} />,
};

function highlightJsonLine(line: string): React.ReactNode[] {
  const pattern =
    /(\s+|"(?:\\.|[^"\\])*"(?=\s*:)|"(?:\\.|[^"\\])*"|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b|\b(?:true|false|null)\b|[{}[\],:])/g;
  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let tokenIndex = 0;
  for (const match of line.matchAll(pattern)) {
    const token = match[0];
    const start = match.index ?? 0;
    if (start > lastIndex) {
      nodes.push(<span key={`p-${tokenIndex++}`}>{line.slice(lastIndex, start)}</span>);
    }
    let className = "";
    if (/^\s+$/.test(token)) {
      className = "";
    } else if (token.startsWith('"')) {
      const rest = line.slice(start + token.length).trimStart();
      className = rest.startsWith(":") ? "text-sky-600 dark:text-sky-400" : "text-emerald-600 dark:text-emerald-400";
    } else if (/^(?:true|false|null)$/.test(token)) {
      className = "text-purple-600 dark:text-purple-400";
    } else if (/^-?\d/.test(token)) {
      className = "text-amber-600 dark:text-amber-400";
    } else {
      className = "text-muted-foreground";
    }
    nodes.push(
      <span key={`t-${tokenIndex++}`} className={className}>
        {token}
      </span>,
    );
    lastIndex = start + token.length;
  }
  if (lastIndex < line.length) {
    nodes.push(<span key={`p-${tokenIndex++}`}>{line.slice(lastIndex)}</span>);
  }
  return nodes;
}

function highlightMarkupLine(line: string): React.ReactNode[] {
  const pattern = /(<!--.*?-->|<\/?[A-Za-z][^>]*>|&[a-zA-Z#0-9]+;)/g;
  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let tokenIndex = 0;
  for (const match of line.matchAll(pattern)) {
    const token = match[0];
    const start = match.index ?? 0;
    if (start > lastIndex) {
      nodes.push(<span key={`p-${tokenIndex++}`}>{line.slice(lastIndex, start)}</span>);
    }
    let className = "text-sky-600 dark:text-sky-400";
    if (token.startsWith("<!--")) {
      className = "text-muted-foreground italic";
    } else if (token.startsWith("&")) {
      className = "text-amber-600 dark:text-amber-400";
    }
    nodes.push(
      <span key={`t-${tokenIndex++}`} className={className}>
        {token}
      </span>,
    );
    lastIndex = start + token.length;
  }
  if (lastIndex < line.length) {
    nodes.push(<span key={`p-${tokenIndex++}`}>{line.slice(lastIndex)}</span>);
  }
  return nodes;
}

function highlightLine(line: string, language: PreviewLanguage): React.ReactNode {
  if (language === "json") {
    return highlightJsonLine(line);
  }
  if (language === "html" || language === "xml") {
    return highlightMarkupLine(line);
  }
  return line;
}

function numberedText(content: string): string {
  return content
    .split("\n")
    .map((line, index) => `${String(index + 1).padStart(5, " ")}  ${line}`)
    .join("\n");
}

function CodePreview({ content, language }: { content: string; language: PreviewLanguage }) {
  const lines = React.useMemo(() => content.split("\n"), [content]);
  const plainFallback = content.length > PLAIN_CHAR_LIMIT || lines.length > PLAIN_LINE_LIMIT || language === "text";
  if (plainFallback) {
    return (
      <pre className="min-w-max whitespace-pre p-4 font-mono text-xs leading-relaxed">{numberedText(content)}</pre>
    );
  }
  return (
    <div className="min-w-max p-4 font-mono text-xs leading-relaxed">
      {lines.map((line, index) => (
        <div key={index} className="flex">
          <span className="w-12 shrink-0 select-none pr-3 text-right text-muted-foreground/60">{index + 1}</span>
          <span className="whitespace-pre">{highlightLine(line, language)}</span>
        </div>
      ))}
    </div>
  );
}

function MarkdownPreview({ content }: { content: string }) {
  const lineCount = React.useMemo(() => content.split("\n").length, [content]);
  if (content.length > PLAIN_CHAR_LIMIT || lineCount > PLAIN_LINE_LIMIT) {
    return <CodePreview content={content} language="text" />;
  }
  return (
    <div className="min-w-0 space-y-1.5 p-4 text-sm [&>*:first-child]:mt-0">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={markdownComponents}>
        {content}
      </ReactMarkdown>
    </div>
  );
}

export function WorkspaceFilePreview({ file }: { file: WorkspaceFile }) {
  const [content, setContent] = React.useState<string | null>(null);
  const [imageURL, setImageURL] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [tailPreview, setTailPreview] = React.useState(false);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    let cancelled = false;
    let objectURL = "";
    setContent(null);
    setImageURL(null);
    setError("");
    setTailPreview(false);
    setLoading(false);

    const path = file.path;
    if (isRasterImagePath(path)) {
      if (file.size > MAX_IMAGE_BYTES) {
        setError(en.workspace.imageTooLarge);
        return;
      }
      setLoading(true);
      fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, { headers: authHeaders() })
        .then(async (response) => {
          if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
          }
          const blob = await response.blob();
          if (blob.size > MAX_IMAGE_BYTES) {
            throw new Error(en.workspace.imageTooLarge);
          }
          const nextURL = URL.createObjectURL(blob);
          if (cancelled) {
            URL.revokeObjectURL(nextURL);
            return;
          }
          objectURL = nextURL;
          setImageURL(nextURL);
        })
        .catch((fetchError) => {
          if (!cancelled) {
            setError(`${en.workspace.loadFailed} ${(fetchError as Error).message}`);
          }
        })
        .finally(() => {
          if (!cancelled) {
            setLoading(false);
          }
        });
      return () => {
        cancelled = true;
        if (objectURL) {
          URL.revokeObjectURL(objectURL);
        }
      };
    }

    if (!file.too_large && typeof file.content === "string") {
      setContent(file.content);
      return;
    }
    if (file.binary && !file.too_large) {
      setError(en.workspace.binaryUnsupported);
      return;
    }

    setLoading(true);
    setTailPreview(file.too_large === true || file.size > LARGE_FILE_BYTES);
    const start = Math.max(0, file.size - TAIL_BYTES);
    const range = file.size > TAIL_BYTES ? `bytes=${start}-${file.size - 1}` : `bytes=-${TAIL_BYTES}`;
    fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
      headers: { ...authHeaders(), Range: range },
    })
      .then(async (response) => {
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }
        const buffer = await response.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        if (bytes.includes(0)) {
          throw new Error(en.workspace.binaryUnsupported);
        }
        const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        if (!cancelled) {
          setContent(decoded);
        }
      })
      .catch((fetchError) => {
        if (!cancelled) {
          setError(`${en.workspace.loadFailed} ${(fetchError as Error).message}`);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [file.path, file.size, file.content, file.binary, file.too_large]);

  React.useEffect(() => {
    if (!tailPreview || content === null) {
      return;
    }
    const element = scrollRef.current;
    if (!element) {
      return;
    }
    const frame = window.requestAnimationFrame(() => {
      element.scrollTop = element.scrollHeight;
    });
    return () => window.cancelAnimationFrame(frame);
  }, [tailPreview, content]);

  const isImage = isRasterImagePath(file.path);
  const isSvg = isSvgPath(file.path);
  const language = previewLanguageFor(file.path);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {isSvg && !loading && !error ? (
        <div className="border-b bg-muted/40 px-3 py-1.5 text-muted-foreground text-xs">{en.workspace.svgAsSource}</div>
      ) : null}
      {tailPreview && !loading && !error ? (
        <div className="border-b bg-muted/40 px-3 py-1.5 text-muted-foreground text-xs">{en.workspace.tailPreview}</div>
      ) : null}
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto">
        {loading ? (
          <div className="flex h-full items-center justify-center gap-2 p-8 text-muted-foreground text-xs">
            <Spinner className="size-4" /> {en.common.loading}
          </div>
        ) : error ? (
          <div className="flex h-full items-center justify-center p-8 text-center text-muted-foreground text-xs">
            {error}
          </div>
        ) : isImage && imageURL ? (
          <div className="flex min-h-full items-center justify-center p-4">
            <img src={imageURL} alt={file.path} className="max-h-full max-w-full rounded object-contain" />
          </div>
        ) : content !== null ? (
          isMarkdownPath(file.path) ? (
            <MarkdownPreview content={content} />
          ) : (
            <CodePreview content={content} language={language} />
          )
        ) : null}
      </div>
    </div>
  );
}
