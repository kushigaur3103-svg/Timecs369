/**
 * TCS Security Engine - Scanner Runner
 * Executes TCS CLI and parses JSON output with autofix metadata.
 */

import * as vscode from "vscode";
import { spawn } from "child_process";
import { TCSScanResult, TCSFinding } from "./types";

export class ScannerRunner {
  private readonly outputChannel: vscode.OutputChannel;
  private warnedMissingCli = false;

  constructor() {
    this.outputChannel = vscode.window.createOutputChannel("TimeCS");
  }

  /**
   * Resolve either a local cli.py script or an installed `timecs` CLI binary
   * without invoking a shell.
   */
  private async resolveScannerInvocation(): Promise<{
    command: string;
    prefixArgs: string[];
    cwd: string;
  } | null> {
    const fs = require("fs");
    const path = require("path");
    const config = vscode.workspace.getConfiguration("timecs");
    const pythonPath = config.get<string>("pythonPath", "python").trim() || "python";
    const configuredPath = config.get<string>("cliPath", "").trim();

    const cliCandidates: string[] = [];

    // Strategy 1: Explicit user configuration (script or standalone timecs binary)
    if (configuredPath) {
      let resolvedExplicit = configuredPath;
      if (!path.isAbsolute(configuredPath)) {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (workspaceFolders && workspaceFolders.length > 0) {
          resolvedExplicit = path.join(workspaceFolders[0].uri.fsPath, configuredPath);
        }
      }
      const normalizedExplicit = path.normalize(resolvedExplicit);
      try {
        if (fs.existsSync(normalizedExplicit)) {
          if (normalizedExplicit.toLowerCase().endsWith(".py")) {
            this.log(`Found configured cli.py at: ${normalizedExplicit}`);
            return {
              command: pythonPath,
              prefixArgs: [normalizedExplicit],
              cwd: path.dirname(normalizedExplicit),
            };
          }
          this.log(`Found configured timecs binary at: ${normalizedExplicit}`);
          return {
            command: normalizedExplicit,
            prefixArgs: [],
            cwd:
              vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ??
              path.dirname(normalizedExplicit),
          };
        }
      } catch {
        // Continue to fallback strategies
      }
    }

    // Strategy 2 & 3: Workspace root / parent / extension dir cli.py
    const workspaceFolders = vscode.workspace.workspaceFolders;
    const workspaceCwd = workspaceFolders?.[0]?.uri.fsPath;
    if (workspaceCwd) {
      cliCandidates.push(path.join(workspaceCwd, "cli.py"));
      cliCandidates.push(path.join(workspaceCwd, "..", "cli.py"));
    }
    cliCandidates.push(path.join(__dirname, "..", "..", "cli.py"));

    for (const candidate of cliCandidates) {
      try {
        const normalized = path.normalize(candidate);
        if (fs.existsSync(normalized)) {
          this.warnedMissingCli = false;
          this.log(`Found cli.py at: ${normalized}`);
          return {
            command: pythonPath,
            prefixArgs: [normalized],
            cwd: path.dirname(normalized),
          };
        }
      } catch {
        // Silently skip invalid paths
      }
    }

    // Strategy 4: Search PATH directly for timecs/tcsec binary without shell expansion
    const pathEntries = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
    const binNames =
      process.platform === "win32"
        ? ["timecs.exe", "tcsec.exe", "timecs.cmd", "timecs"]
        : ["timecs", "tcsec"];

    for (const dir of pathEntries) {
      for (const binName of binNames) {
        const fullBin = path.join(dir, binName);
        try {
          if (fs.existsSync(fullBin) && fs.statSync(fullBin).isFile()) {
            this.warnedMissingCli = false;
            this.log(`Found timecs binary on PATH: ${fullBin}`);
            return {
              command: fullBin,
              prefixArgs: [],
              cwd: workspaceCwd ?? dir,
            };
          }
        } catch {
          // Skip unreadable PATH directories
        }
      }
    }

    this.log("ERROR: Could not locate cli.py or timecs CLI binary.");
    return null;
  }

  /**
   * Execute TCS scan on a file and return parsed findings.
   * @param filePath Absolute path to the Python file to scan
   * @param options.lines  Comma-separated 1-indexed line ranges for --lines (incremental scan)
   * @param options.content Unsaved buffer text; scanned via a temp copy so live edits are covered
   * @returns Parsed TCSScanResult or null on failure
   */
  async scanFile(
    filePath: string,
    options: { lines?: string; content?: string } = {}
  ): Promise<TCSScanResult | null> {
    const invocation = await this.resolveScannerInvocation();
    if (!invocation) {
      if (!this.warnedMissingCli) {
        this.warnedMissingCli = true;
        vscode.window
          .showWarningMessage(
            "TimeCS: The `timecs` CLI engine is not installed yet. Install it now to enable live security scanning and 1-click autofix.",
            "Install TimeCS CLI",
            "Open Settings"
          )
          .then((choice) => {
            if (choice === "Install TimeCS CLI") {
              this.warnedMissingCli = false;
              const term = vscode.window.createTerminal("TimeCS Installer");
              term.show(true);
              term.sendText("python -m pip install -U timecs", true);
            } else if (choice === "Open Settings") {
              vscode.commands.executeCommand("workbench.action.openSettings", "timecs.cliPath");
            }
          });
      }
      return null;
    }

    const enableAutoFix = vscode.workspace.getConfiguration("timecs")
      .get<boolean>("enableAutoFix", true);

    const timeoutMs = vscode.workspace.getConfiguration("timecs")
      .get<number>("timeoutMs", 10000);

    // The CLI reads from disk, so an unsaved buffer is staged in a temp copy and
    // findings are re-attributed to the real file afterwards.
    const scanTarget = this.stageScanTarget(filePath, options.content);
    if (scanTarget === null) {
      return null;
    }

    const args = [
      ...invocation.prefixArgs,
      "scan",
      scanTarget,
      "--format",
      "json",
    ];
    if (options.lines) {
      args.push("--lines", options.lines);
    }
    if (enableAutoFix) {
      args.push("--with-autofix");
    }

    this.log(`Scanning: ${filePath}${options.lines ? ` [lines ${options.lines}]` : ""}`);
    this.log(`Executable: ${invocation.command} (${args.length} args, shell=false)`);

    try {
      const result = await this.runProcess(
        invocation.command,
        args,
        invocation.cwd,
        timeoutMs
      );
      if (result) {
        result.findings = (result.findings ?? []).map((finding) => ({
          ...finding,
          file: options.content ? filePath : finding.file || filePath,
          line: finding.line || finding.line_number || 1,
        }));
      }
      return result;
    } finally {
      this.cleanupStagedFile(scanTarget, options.content);
    }
  }

  /** Temp file map keyed by staged path -> original path. */
  private readonly stagedFiles = new Map<string, string>();

  /**
   * Stage an unsaved buffer into a temp file so the disk-reading CLI can scan it.
   * Returns the path to scan. Falls back to the original path on write failure.
   */
  private stageScanTarget(filePath: string, content?: string): string | null {
    if (content === undefined) {
      return filePath;
    }

    const fs = require("fs");
    const os = require("os");
    const path = require("path");

    const crypto = require("crypto");
    const stagingDir = path.join(os.tmpdir(), "tcs-incremental");
    const uniqueTag = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
    const stagedPath = path.join(
      stagingDir,
      `${uniqueTag}-${path.basename(filePath)}`
    );

    try {
      fs.mkdirSync(stagingDir, { recursive: true });
      fs.writeFileSync(stagedPath, content, "utf8");
      this.stagedFiles.set(stagedPath, filePath);
      return stagedPath;
    } catch (error) {
      this.log(`STAGE ERROR: could not write ${stagedPath}: ${error}`);
      vscode.window.showWarningMessage(
        "TimeCS: Could not stage unsaved buffer for scanning; showing saved-file results."
      );
      return filePath;
    }
  }

  private cleanupStagedFile(scannedPath: string, content?: string): void {
    if (content === undefined) {
      return;
    }
    const fs = require("fs");
    this.stagedFiles.delete(scannedPath);
    try {
      fs.unlinkSync(scannedPath);
    } catch {
      // Temp file already removed or unlockable; the OS temp dir cleans up.
    }
  }

  private runProcess(
    command: string,
    args: string[],
    cwd: string,
    timeoutMs: number
  ): Promise<TCSScanResult | null> {
    return new Promise((resolve) => {
      const child = spawn(command, args, {
        cwd,
        shell: false,
        stdio: ["ignore", "pipe", "pipe"],
      });

      let stdout = "";
      let stderr = "";
      let settled = false;

      const timeout = setTimeout(() => {
        if (settled) {
          return;
        }
        settled = true;
        child.kill();
        vscode.window.showWarningMessage(
          `TimeCS scan timed out after ${timeoutMs}ms`
        );
        this.log(`TIMEOUT: Scan exceeded ${timeoutMs}ms budget`);
        resolve(null);
      }, timeoutMs);

      child.stdout.on("data", (data: Buffer) => {
        stdout += data.toString();
      });

      child.stderr.on("data", (data: Buffer) => {
        stderr += data.toString();
      });

      child.on("close", (code: number | null) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timeout);

        if (stderr.trim()) {
          this.log(`STDERR: ${stderr}`);
        }

        // Exit code 1 means findings found (acceptable), 0 means clean
        if (code !== 0 && code !== 1) {
          this.log(`ERROR: Process exited with code ${code}`);
          vscode.window.showWarningMessage(
            `TimeCS scan exited with code ${code}. Check the TimeCS output panel for details.`
          );
          resolve(null);
          return;
        }

        try {
          const trimmed = stdout.trim();
          const jsonStart = trimmed.indexOf("{");
          const payloadText = jsonStart >= 0 ? trimmed.slice(jsonStart) : trimmed;
          const result: TCSScanResult = JSON.parse(payloadText);
          this.log(
            `SUCCESS (exit ${code}): Found ${(result.findings ?? []).length} finding(s) in ${result.duration_ms}ms`
          );
          resolve(result);
        } catch {
          this.log(`PARSE ERROR: Failed to parse JSON output`);
          this.log(`STDOUT: ${stdout.substring(0, 500)}`);
          vscode.window.showWarningMessage(
            "TimeCS: Failed to parse scan JSON output. Check the TimeCS output panel."
          );
          resolve(null);
        }
      });

      child.on("error", (error: NodeJS.ErrnoException) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timeout);
        if (error.code === "ENOENT") {
          this.log(`MISSING BINARY (ENOENT): ${command}`);
          if (!this.warnedMissingCli) {
            this.warnedMissingCli = true;
            vscode.window.showWarningMessage(
              `TimeCS: Could not execute '${command}'. Check \`timecs.pythonPath\` or \`timecs.cliPath\` in settings.`
            );
          }
        } else {
          this.log(`SPAWN ERROR: ${error.message}`);
          vscode.window.showWarningMessage(
            `TimeCS scanner failed to start: ${error.message}`
          );
        }
        resolve(null);
      });
    });
  }

  /**
   * Log message to TCS output channel.
   */
  private log(message: string): void {
    const timestamp = new Date().toISOString();
    this.outputChannel.appendLine(`[${timestamp}] ${message}`);
  }

  /**
   * Show the output channel.
   */
  showOutput(): void {
    this.outputChannel.show();
  }
}
