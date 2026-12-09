/**
 * TCS Security Engine - Extension Entry Point
 * Activates diagnostics provider and registers commands.
 */

import * as vscode from "vscode";
import { ScannerRunner } from "./scannerRunner";
import { DiagnosticsProvider } from "./diagnostics";
import { TCSCodeActionProvider, findImportInsertLine, getMissingStdlibImports } from "./codeActions";
import {
  IncrementalScanScheduler,
  LineRange,
  SCAN_DEBOUNCE_MS,
  rangeFromContentChange,
} from "./incremental";

let diagnosticsProvider: DiagnosticsProvider | undefined;
let scannerRunner: ScannerRunner | undefined;
let codeActionProvider: TCSCodeActionProvider | undefined;
let scanScheduler: IncrementalScanScheduler | undefined;
let isFixingAll = false;

/** Per-file scan generation, used to discard results superseded by a newer scan. */
const scanGeneration = new Map<string, number>();

export function activate(context: vscode.ExtensionContext) {
  console.log("TimeCS Security Engine extension is now active!");

  // Initialize providers
  diagnosticsProvider = new DiagnosticsProvider();
  scannerRunner = new ScannerRunner();
  codeActionProvider = new TCSCodeActionProvider(diagnosticsProvider);

  // Coalesce keystroke-triggered scans into one debounced, line-scoped run per file.
  scanScheduler = new IncrementalScanScheduler(SCAN_DEBOUNCE_MS, (filePath, lines) => {
    const openDocument = vscode.workspace.textDocuments.find(
      (doc) => doc.uri.fsPath === filePath
    );
    if (!openDocument || openDocument.languageId !== "python") {
      scanScheduler?.scanCompleted(filePath);
      return;
    }
    scanDocument(openDocument, lines).finally(() => {
      scanScheduler?.scanCompleted(filePath);
    });
  });

  const scanCommand = vscode.commands.registerCommand("timecs.scanCurrentFile", async () => { await handleManualScan(); });
  const legacyScanCommand = vscode.commands.registerCommand("tcs.scanCurrentFile", async () => { await handleManualScan(); });
  const fixAllCommand = vscode.commands.registerCommand("timecs.fixAllInFile", async () => { await handleFixAllInFile(); });
  const showOutputCommand = vscode.commands.registerCommand("timecs.showOutput", () => { scannerRunner?.showOutput(); });
  const legacyShowOutputCommand = vscode.commands.registerCommand("tcs.showOutput", () => { scannerRunner?.showOutput(); });
  const applyFixCommand = vscode.commands.registerCommand("timecs.applyFix", (finding?: { cwe?: string }) => { const label = finding?.cwe ? " (" + finding.cwe + ")" : ""; vscode.window.setStatusBarMessage("TimeCS: Applied autofix" + label, 3000); });
  const legacyApplyFixCommand = vscode.commands.registerCommand("tcs.applyFix", (finding?: { cwe?: string }) => { const label = finding?.cwe ? " (" + finding.cwe + ")" : ""; vscode.window.setStatusBarMessage("TimeCS: Applied autofix" + label, 3000); });

  // Register CodeActionProvider for Quick Fixes
  const codeActionRegistration = vscode.languages.registerCodeActionsProvider(
    "python",
    codeActionProvider,
    {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }
  );

  // Register on-save hook if enabled
  let saveListener: vscode.Disposable | undefined;
  let changeListener: vscode.Disposable | undefined;
  const updateSaveListener = () => {
    if (saveListener) {
      saveListener.dispose();
    }
    if (changeListener) {
      changeListener.dispose();
    }

    const scanOnSave = vscode.workspace
      .getConfiguration("timecs")
      .get<boolean>("scanOnSave", true);

    if (scanOnSave) {
      // Saving flushes accumulated edit ranges and runs an authoritative full scan.
      saveListener = vscode.workspace.onDidSaveTextDocument(async (document) => {
        if (document.languageId === "python") {
          scanScheduler?.reset(document.uri.fsPath);
          await scanDocument(document);
        }
      });

      // Typing schedules debounced, line-scoped incremental scans only.
      changeListener = vscode.workspace.onDidChangeTextDocument((event) => {
        const document = event.document;
        if (document.languageId !== "python" || !scanScheduler || isFixingAll) {
          return;
        }
        const lineCountChanged = event.contentChanges.some((change) => {
          const oldLines = change.range.end.line - change.range.start.line;
          const newLines = change.text.split("\n").length - 1;
          return oldLines !== newLines;
        });
        if (lineCountChanged) {
          scanScheduler.reset(document.uri.fsPath);
          diagnosticsProvider?.clearFileDiagnostics(document.uri.fsPath);
          setTimeout(() => {
            if (!isFixingAll) {
              scanDocument(document);
            }
          }, SCAN_DEBOUNCE_MS);
          return;
        }
        const ranges: LineRange[] = event.contentChanges
          .map(rangeFromContentChange)
          .filter((range) => range.end >= range.start);
        if (ranges.length > 0) {
          scanScheduler.recordChange(document.uri.fsPath, ranges);
        }
      });

      context.subscriptions.push(saveListener, changeListener);
    }
  };

  // Listen for configuration changes
  const configChangeListener = vscode.workspace.onDidChangeConfiguration((e) => {
    if (e.affectsConfiguration("timecs.scanOnSave")) {
      updateSaveListener();
    }
  });

  // Initial setup
  updateSaveListener();

  context.subscriptions.push(scanCommand, legacyScanCommand, fixAllCommand, showOutputCommand, legacyShowOutputCommand, applyFixCommand, legacyApplyFixCommand, configChangeListener, codeActionRegistration);
  context.subscriptions.push({ dispose: () => scanScheduler?.dispose() });

  // Scan current file on activation if it's Python
  const activeEditor = vscode.window.activeTextEditor;
  if (activeEditor && activeEditor.document.languageId === "python") {
    // Small delay to allow extension to fully initialize
    setTimeout(() => {
      scanDocument(activeEditor.document);
    }, 500);
  }
}

/**
 * Handle manual scan command invocation.
 */
async function handleManualScan(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.languageId !== "python") {
    vscode.window.showWarningMessage(
      "TimeCS: Open a Python file to run a scan."
    );
    return;
  }

  await scanDocument(editor.document);
}

/**
 * Scan a document and update diagnostics.
 * @param lines CLI --lines spec restricting the scan to modified ranges (incremental)
 */
async function scanDocument(
  document: vscode.TextDocument,
  lines?: string
): Promise<void> {
  if (!scannerRunner || !diagnosticsProvider) {
    return;
  }

  const filePath = document.uri.fsPath;
  const generation = (scanGeneration.get(filePath) ?? 0) + 1;
  scanGeneration.set(filePath, generation);

  // The buffer is scanned from disk unless it has unsaved edits, in which case the
  // live text is staged so incremental results match what the user sees.
  const content = document.isDirty ? document.getText() : undefined;

  const result = await scannerRunner.scanFile(filePath, { lines, content });

  // A newer scan started while this one ran; its results are stale.
  if (scanGeneration.get(filePath) !== generation) {
    return;
  }

  if (!result) {
    return;
  }

  if (lines) {
    // Partial scan: replace only the covered ranges, keep the rest cached.
    diagnosticsProvider.updateDiagnostics(filePath, result.findings, {
      scannedRanges: parseCliLines(lines),
      announce: false,
    });
    return;
  }

  if (result.findings.length > 0) {
    diagnosticsProvider.updateDiagnostics(filePath, result.findings);
  } else {
    // Clean scan with no findings
    diagnosticsProvider.clearFileDiagnostics(filePath);
    vscode.window.showInformationMessage(
      `TimeCS: No vulnerabilities found in ${document.fileName.split("/").pop()}`
    );
  }
}

function parseCliLines(spec: string): LineRange[] {
  return spec
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const [start, end] = part.split("-").map(Number);
      return { start, end: Number.isFinite(end as number) ? end : start };
    });
}

export function deactivate(): void {
  if (scanScheduler) {
    scanScheduler.dispose();
  }
  if (diagnosticsProvider) {
    diagnosticsProvider.dispose();
  }
  // CodeActionProvider doesn't need explicit disposal, handled by registration
}

async function handleFixAllInFile(): Promise<void> {
  if (isFixingAll) {
    return;
  }
  const editor = vscode.window.activeTextEditor;
  if (!editor || editor.document.languageId !== "python") {
    vscode.window.showWarningMessage("TimeCS: Open a Python file to apply autofixes.");
    return;
  }
  if (!diagnosticsProvider || !scannerRunner) {
    return;
  }

  isFixingAll = true;
  try {
    const filePath = editor.document.uri.fsPath;
    let findings = diagnosticsProvider.getAllFindingsForFile(filePath);
    if (findings.length === 0) {
      await scanDocument(editor.document);
      findings = diagnosticsProvider.getAllFindingsForFile(filePath);
    }

    const fixable = findings.filter((f) =>
      Boolean(f.autofix && f.autofix.replacement_text && f.autofix.replacement_text.trim() !== "")
    );
    if (fixable.length === 0) {
      vscode.window.showInformationMessage("TimeCS: No auto-fixable vulnerabilities found in this file.");
      return;
    }

    let totalApplied = 0;
    for (let pass = 0; pass < 3; pass++) {
      if (pass > 0) {
        diagnosticsProvider.clearFileDiagnostics(filePath);
        await scanDocument(editor.document);
        findings = diagnosticsProvider.getAllFindingsForFile(filePath);
      }
      const passFixable = findings.filter((f) =>
        Boolean(f.autofix && f.autofix.replacement_text && f.autofix.replacement_text.trim() !== "")
      );
      if (passFixable.length === 0) {
        break;
      }
      const candidates: { range: vscode.Range; text: string }[] = [];
      for (const f of passFixable) {
        const r = f.autofix!.range;
        const startLine = r ? Math.max(0, r.start_line - 1) : Math.max(0, (f.line || 1) - 1);
        const endLine = r ? Math.max(startLine, r.end_line - 1) : startLine;
        if (endLine >= editor.document.lineCount) {
          continue;
        }
        const startCol = r ? Math.max(0, r.start_col) : 0;
        const endCol = r ? Math.max(0, r.end_col) : editor.document.lineAt(endLine).text.length;
        const range = new vscode.Range(startLine, startCol, endLine, endCol);
        const text = f.autofix!.replacement_text;
        if (editor.document.getText(range) === text) {
          continue;
        }
        candidates.push({ range, text });
      }
      candidates.sort(
        (a, b) =>
          b.range.start.line - a.range.start.line ||
          b.range.start.character - a.range.start.character
      );
      const edit = new vscode.WorkspaceEdit();
      const appliedRanges: vscode.Range[] = [];
      const appliedTexts: string[] = [];
      let skippedOverlap = false;
      for (const item of candidates) {
        if (appliedRanges.some((prev) => prev.intersection(item.range) !== undefined)) {
          skippedOverlap = true;
          continue;
        }
        edit.replace(editor.document.uri, item.range, item.text);
        appliedRanges.push(item.range);
        appliedTexts.push(item.text);
      }
      if (appliedRanges.length === 0) {
        break;
      }
      const docText = editor.document.getText();
      const existingDocLines = new Set(docText.split(/\r?\n/).map((line) => line.trim()));
      const defaultInsLine = findImportInsertLine(docText);
      for (const f of passFixable) {
        for (const extra of f.autofix?.additional_edits ?? []) {
          const trimmed = extra.replacement_text.trim();
          if (trimmed && !existingDocLines.has(trimmed)) {
            existingDocLines.add(trimmed);
            const insLine = extra.range?.start_line && extra.range.start_line > 1 ? Math.min(editor.document.lineCount, extra.range.start_line - 1) : defaultInsLine;
            edit.insert(editor.document.uri, new vscode.Position(insLine, 0), extra.replacement_text);
          }
        }
      }
      for (const imp of getMissingStdlibImports(docText, appliedTexts)) {
        const trimmed = imp.trim();
        if (trimmed && !existingDocLines.has(trimmed)) {
          existingDocLines.add(trimmed);
          edit.insert(editor.document.uri, new vscode.Position(defaultInsLine, 0), imp);
        }
      }
      const ok = await vscode.workspace.applyEdit(edit);
      if (!ok) {
        break;
      }
      totalApplied += appliedRanges.length;
      if (!skippedOverlap) {
        break;
      }
    }
    if (totalApplied > 0) {
      diagnosticsProvider.clearFileDiagnostics(filePath);
      const fileName = editor.document.fileName.split(/[\\/]/).pop();
      vscode.window.showInformationMessage(`TimeCS: Fixed ${totalApplied} issue(s) in ${fileName}`);
      await scanDocument(editor.document);
    }
  } finally {
    isFixingAll = false;
  }
}
