import React, { useEffect, useMemo, useRef, useState } from "react";
import CodeMirror, { EditorView, keymap } from "@uiw/react-codemirror";
import { yaml as yamlLang } from "@codemirror/lang-yaml";
import { linter, lintGutter, type Diagnostic } from "@codemirror/lint";
import { foldAll, unfoldAll, indentUnit } from "@codemirror/language";
import { openSearchPanel } from "@codemirror/search";
import { oneDark } from "@codemirror/theme-one-dark";
import { load as parseYaml } from "js-yaml";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FoldVertical,
  RotateCcw,
  Search,
  UnfoldVertical,
} from "lucide-react";
import { useI18n } from "../i18n";

export interface YamlErrorInfo {
  message: string;
  line?: number;
  column?: number;
}

export function parseServerYamlError(message: string): YamlErrorInfo {
  const lineColMatch = message.match(/\bat line (\d+)(?:\s+column (\d+))?/i);
  if (lineColMatch) {
    return {
      message,
      line: Number(lineColMatch[1]),
      column: lineColMatch[2] ? Number(lineColMatch[2]) : undefined,
    };
  }
  const lineOnlyMatch = message.match(/\bline\s+(\d+)\b/i);
  if (lineOnlyMatch) {
    return { message, line: Number(lineOnlyMatch[1]) };
  }
  return { message };
}

function checkClientYamlSyntax(source: string): YamlErrorInfo | null {
  if (!source.trim()) {
    return { message: "YAML configuration cannot be empty", line: 1, column: 1 };
  }
  try {
    const parsed = parseYaml(source);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {
        message: "Top-level xenon.yaml configuration must be a YAML mapping",
        line: 1,
        column: 1,
      };
    }
    return null;
  } catch (err: any) {
    const line = typeof err?.mark?.line === "number" ? err.mark.line + 1 : 1;
    const column = typeof err?.mark?.column === "number" ? err.mark.column + 1 : 1;
    const reason = err?.reason || err?.message || "Invalid YAML syntax";
    return { message: String(reason), line, column };
  }
}

interface YamlCodeEditorProps {
  value: string;
  originalValue: string;
  onChange: (value: string) => void;
  dark: boolean;
  serverError: YamlErrorInfo | null;
  onClearServerError: () => void;
  onSave: () => void;
  onReset: () => void;
  onValidityChange?: (hasSyntaxError: boolean) => void;
}

export const YamlCodeEditor: React.FC<YamlCodeEditorProps> = ({
  value,
  originalValue,
  onChange,
  dark,
  serverError,
  onClearServerError,
  onSave,
  onReset,
  onValidityChange,
}) => {
  const { t } = useI18n();
  const viewRef = useRef<EditorView | null>(null);
  const onSaveRef = useRef(onSave);
  onSaveRef.current = onSave;

  const [cursor, setCursor] = useState({ line: 1, col: 1, totalLines: 1 });
  const [folded, setFolded] = useState(false);
  const [copied, setCopied] = useState(false);

  const [clientError, setClientError] = useState<YamlErrorInfo | null>(() => checkClientYamlSyntax(value));
  const isDirty = value !== originalValue;

  useEffect(() => {
    const id = setTimeout(() => {
      setClientError(checkClientYamlSyntax(value));
    }, 200);
    return () => clearTimeout(id);
  }, [value]);

  useEffect(() => {
    onValidityChange?.(clientError !== null);
  }, [clientError, onValidityChange]);

  const activeError = clientError ?? serverError;

  const jumpToLine = (lineNum?: number, colNum?: number) => {
    const view = viewRef.current;
    if (!view || !lineNum) return;
    const clampedLine = Math.max(1, Math.min(lineNum, view.state.doc.lines));
    const lineObj = view.state.doc.line(clampedLine);
    const colOffset = colNum ? Math.min(Math.max(0, colNum - 1), lineObj.length) : 0;
    const pos = lineObj.from + colOffset;
    view.dispatch({
      selection: { anchor: pos },
      effects: EditorView.scrollIntoView(pos, { y: "center" }),
    });
    view.focus();
  };

  const yamlLinter = useMemo(
    () =>
      linter(
        (view): Diagnostic[] => {
          const doc = view.state.doc;
          const text = doc.toString();
          const syntaxIssue = checkClientYamlSyntax(text);
          if (syntaxIssue) {
            const lineNum = Math.max(1, Math.min(syntaxIssue.line ?? 1, doc.lines));
            const lineObj = doc.line(lineNum);
            const colOffset = syntaxIssue.column
              ? Math.min(Math.max(0, syntaxIssue.column - 1), lineObj.length)
              : 0;
            const from = Math.min(lineObj.from + colOffset, doc.length);
            const to = Math.max(from + 1, lineObj.to);
            return [
              {
                from,
                to: Math.min(to, doc.length),
                severity: "error",
                message: syntaxIssue.message,
              },
            ];
          }
          if (serverError) {
            const lineNum = Math.max(1, Math.min(serverError.line ?? 1, doc.lines));
            const lineObj = doc.line(lineNum);
            return [
              {
                from: lineObj.from,
                to: Math.max(lineObj.from + (lineObj.length > 0 ? 1 : 0), lineObj.to),
                severity: "error",
                message: serverError.message,
              },
            ];
          }
          return [];
        },
        { delay: 200 }
      ),
    [serverError]
  );

  const extensions = useMemo(
    () => [
      yamlLang(),
      indentUnit.of("  "),
      lintGutter(),
      yamlLinter,
      keymap.of([
        {
          key: "Mod-s",
          preventDefault: true,
          run: () => {
            onSaveRef.current();
            return true;
          },
        },
      ]),
    ],
    [yamlLinter]
  );

  const handleToggleFold = () => {
    const view = viewRef.current;
    if (!view) return;
    if (folded) {
      unfoldAll(view);
      setFolded(false);
    } else {
      foldAll(view);
      setFolded(true);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in non-secure context
    }
  };

  return (
    <div className="space-y-2">
      {/* Editor Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {clientError ? (
            <button
              type="button"
              onClick={() => jumpToLine(clientError.line, clientError.column)}
              className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
            >
              <AlertTriangle className="h-3 w-3" />
              {t("yamlSyntaxErrorBadge", {
                line: clientError.line ?? 1,
                col: clientError.column ?? 1,
              })}
            </button>
          ) : serverError ? (
            <button
              type="button"
              onClick={() => jumpToLine(serverError.line ?? 1, serverError.column)}
              className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-medium text-rose-300 hover:bg-rose-500/25"
            >
              <AlertTriangle className="h-3 w-3" />
              {t("yamlServerErrorBadge")}
            </button>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
              <CheckCircle2 className="h-3 w-3" />
              {t("yamlValidBadge")}
            </span>
          )}

          {isDirty && (
            <span className="inline-flex items-center rounded-full border border-amber-500/35 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
              {t("yamlUnsavedChanges")}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              if (viewRef.current) {
                viewRef.current.focus();
                openSearchPanel(viewRef.current);
              }
            }}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800/80 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
            title="Ctrl+F"
          >
            <Search className="h-3 w-3" /> {t("yamlSearchBtn")}
          </button>

          <button
            type="button"
            onClick={handleToggleFold}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800/80 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
          >
            {folded ? (
              <>
                <UnfoldVertical className="h-3 w-3" /> {t("yamlUnfoldAllBtn")}
              </>
            ) : (
              <>
                <FoldVertical className="h-3 w-3" /> {t("yamlFoldAllBtn")}
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800/80 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-700"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" /> {t("yamlCopiedBtn")}
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" /> {t("yamlCopyBtn")}
              </>
            )}
          </button>

          {isDirty && (
            <button
              type="button"
              onClick={() => {
                onClearServerError();
                onReset();
              }}
              className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/20"
            >
              <RotateCcw className="h-3 w-3" /> {t("yamlResetBtn")}
            </button>
          )}
        </div>
      </div>

      {/* Inline Error Banner */}
      {activeError && (
        <div className="flex items-start justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
            <div className="font-mono leading-relaxed break-all">{activeError.message}</div>
          </div>
          {activeError.line && (
            <button
              type="button"
              onClick={() => jumpToLine(activeError.line, activeError.column)}
              className="shrink-0 rounded border border-rose-500/40 bg-rose-500/20 px-2 py-0.5 text-[11px] font-medium hover:bg-rose-500/30"
            >
              {t("yamlJumpToLine", { line: activeError.line })}
            </button>
          )}
        </div>
      )}

      {/* CodeMirror 6 YAML Editor */}
      <div className="overflow-hidden rounded-lg border border-zinc-800">
        <CodeMirror
          value={value}
          height="520px"
          theme={dark ? oneDark : "light"}
          extensions={extensions}
          indentWithTab={true}
          basicSetup={{
            lineNumbers: true,
            highlightActiveLineGutter: true,
            highlightActiveLine: true,
            foldGutter: true,
            dropCursor: true,
            allowMultipleSelections: true,
            indentOnInput: true,
            bracketMatching: true,
            closeBrackets: true,
            autocompletion: true,
            highlightSelectionMatches: true,
            searchKeymap: true,
            foldKeymap: true,
            lintKeymap: true,
          }}
          onCreateEditor={(view) => {
            viewRef.current = view;
            setCursor({
              line: 1,
              col: 1,
              totalLines: view.state.doc.lines,
            });
          }}
          onChange={(val) => {
            if (serverError) onClearServerError();
            onChange(val);
          }}
          onStatistics={(stats) => {
            setCursor({
              line: stats.line.number,
              col: stats.selectionAsSingle.head - stats.line.from + 1,
              totalLines: stats.lineCount,
            });
          }}
          className="text-xs"
        />
      </div>

      {/* Footer Status Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-zinc-400">
        <div className="font-mono">
          {t("yamlCursorStatus", {
            line: cursor.line,
            col: cursor.col,
            total: cursor.totalLines,
          })}
        </div>
        <div>{t("yamlShortcutsHint")}</div>
      </div>
    </div>
  );
};
