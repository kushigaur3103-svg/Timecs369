/**
 * TCS Security Engine - Code Action Provider (Quick Fix)
 * Provides one-click autofix application from VS Code diagnostics.
 */

import * as vscode from "vscode";
import { DiagnosticsProvider } from "./diagnostics";
import { TCSFinding } from "./types";

export function findImportInsertLine(docText: string): number {
  const lines = docText.split(/\r?\n/);
  let idx = 0;
  if (idx < lines.length && lines[idx].startsWith("#!")) { idx++; }
  if (idx < lines.length && /^#.*coding[:=]/.test(lines[idx])) { idx++; }
  while (idx < lines.length && (lines[idx].trim() === "" || lines[idx].trim().startsWith("#"))) { idx++; }
  if (idx < lines.length && (lines[idx].trim().startsWith('"""') || lines[idx].trim().startsWith("'''"))) {
    const quote = lines[idx].trim().slice(0, 3);
    if (lines[idx].trim().length >= 6 && lines[idx].trim().endsWith(quote)) { idx++; }
    else { idx++; while (idx < lines.length && !lines[idx].includes(quote)) { idx++; } if (idx < lines.length) { idx++; } }
  }
  while (idx < lines.length && (lines[idx].trim() === "" || lines[idx].trim().startsWith("from __future__ import"))) { idx++; }
  return idx;
}

export function getMissingStdlibImports(docText: string, replacementTexts: string[]): string[] {
  const combined = replacementTexts.join("\n");
  const rules: Array<{ useRe: RegExp; hasRe: RegExp; stmt: string }> = [
    { useRe: /\bos\./, hasRe: /^\s*(?:import\s+os\b|from\s+os\s+import\b)/m, stmt: "import os\n" },
    { useRe: /\bast\./, hasRe: /^\s*(?:import\s+ast\b|from\s+ast\s+import\b)/m, stmt: "import ast\n" },
    { useRe: /\bhtml\./, hasRe: /^\s*(?:import\s+html\b|from\s+html\s+import\b)/m, stmt: "import html\n" },
    { useRe: /\bsecrets\./, hasRe: /^\s*(?:import\s+secrets\b|from\s+secrets\s+import\b)/m, stmt: "import secrets\n" },
    { useRe: /\bshlex\./, hasRe: /^\s*(?:import\s+shlex\b|from\s+shlex\s+import\b)/m, stmt: "import shlex\n" },
    { useRe: /\bPath\(/, hasRe: /^\s*from\s+pathlib\s+import\s+.*\bPath\b/m, stmt: "from pathlib import Path\n" },
  ];
  const out: string[] = [];
  for (const r of rules) {
    if (r.useRe.test(combined) && !r.hasRe.test(docText)) { out.push(r.stmt); }
  }
  return out;
}

export class TCSCodeActionProvider implements vscode.CodeActionProvider {
  private readonly diagnosticsProvider: DiagnosticsProvider;

  constructor(diagnosticsProvider: DiagnosticsProvider) {
    this.diagnosticsProvider = diagnosticsProvider;
  }

  /**
   * Provide code actions for a given range in a document.
   * Triggered when user presses Ctrl+. or clicks the lightbulb icon.
   */
  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext,
    token: vscode.CancellationToken
  ): vscode.CodeAction[] {
    const codeActions: vscode.CodeAction[] = [];

    // Filter diagnostics to only TCS findings
    const tcsDiagnostics = context.diagnostics.filter(
      (diag) => diag.source === "TimeCS" || diag.source === "TCS"
    );

    if (tcsDiagnostics.length === 0) {
      return codeActions;
    }

    const filePath = document.uri.fsPath;

    for (const diagnostic of tcsDiagnostics) {
      // Extract CWE from diagnostic code
      const cwe = typeof diagnostic.code === "string" ? diagnostic.code : "";
      if (!cwe) {
        continue;
      }

      // Retrieve cached finding with autofix payload
      const finding = this.diagnosticsProvider.getFinding(
        filePath,
        diagnostic.range.start.line + 1, // Convert 0-indexed to 1-indexed
        cwe
      );

      if (!finding || !finding.autofix) {
        continue;
      }

      // Create Quick Fix code action
      const action = this.createQuickFixAction(document, diagnostic, finding);
      if (action) {
        codeActions.push(action);
      }
    }

    return codeActions;
  }

  /**
   * Create a Quick Fix code action for a single diagnostic.
   */
  private createQuickFixAction(
    document: vscode.TextDocument,
    diagnostic: vscode.Diagnostic,
    finding: TCSFinding
  ): vscode.CodeAction | null {
    const autofix = finding.autofix!;

    // Validate that we have replacement text
    if (!autofix.replacement_text || autofix.replacement_text.trim() === "") {
      return null;
    }

    if (autofix.range && autofix.range.start_line - 1 !== diagnostic.range.start.line) {
      return null;
    }

    // Determine the target range for the fix
    const targetRange = this.determineTargetRange(diagnostic, autofix, document);

    if (document.getText(targetRange) === autofix.replacement_text) {
      return null;
    }

    // Create workspace edit
    const edit = new vscode.WorkspaceEdit();
    const docText = document.getText();
    const existingLines = new Set(docText.split(/\r?\n/).map((line) => line.trim()));
    const defaultInsLine = findImportInsertLine(docText);
    if (autofix.additional_edits && autofix.additional_edits.length > 0) {
      for (const extra of autofix.additional_edits) {
        const trimmed = extra.replacement_text.trim();
        if (trimmed && !existingLines.has(trimmed)) {
          existingLines.add(trimmed);
          const insLine = extra.range?.start_line && extra.range.start_line > 1 ? Math.min(document.lineCount, extra.range.start_line - 1) : defaultInsLine;
          edit.insert(document.uri, new vscode.Position(insLine, 0), extra.replacement_text);
        }
      }
    }
    for (const imp of getMissingStdlibImports(docText, [autofix.replacement_text])) {
      const trimmed = imp.trim();
      if (trimmed && !existingLines.has(trimmed)) {
        existingLines.add(trimmed);
        edit.insert(document.uri, new vscode.Position(defaultInsLine, 0), imp);
      }
    }
    edit.replace(document.uri, targetRange, autofix.replacement_text);

    // Create code action
    const action = new vscode.CodeAction(
      `TimeCS Quick-Fix: ${autofix.description}`,
      vscode.CodeActionKind.QuickFix
    );

    action.edit = edit;
    action.isPreferred = true;
    action.diagnostics = [diagnostic];

    // Add command description for telemetry/logging
    action.command = {
      command: "timecs.applyFix",
      title: `Apply ${finding.cwe} fix`,
      arguments: [finding],
    };

    return action;
  }

  /**
   * Determine the target range for applying the autofix.
   * Prefers autofix.range if available, falls back to diagnostic range.
   */
  private determineTargetRange(
    diagnostic: vscode.Diagnostic,
    autofix: TCSFinding["autofix"],
    document: vscode.TextDocument
  ): vscode.Range {
    if (autofix && autofix.range) {
      // Convert from 1-indexed (TCS) to 0-indexed (VS Code)
      return new vscode.Range(
        autofix.range.start_line - 1,
        autofix.range.start_col,
        autofix.range.end_line - 1,
        autofix.range.end_col
      );
    }

    // Fallback to diagnostic range
    return diagnostic.range;
  }
}
