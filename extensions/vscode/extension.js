// TRICS VS Code extension.
//
// Analysis stays in the Rust CLI. This extension only invokes a documented JSON
// command and maps diagnostics to the Problems panel. It does not reimplement
// parsing, security rules or Docker access.

const cp = require("child_process");
const path = require("path");
const vscode = require("vscode");

const PROTOCOL_VERSION = 1;
let diagnostics;
let output;
let timer;

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection("trics");
  output = vscode.window.createOutputChannel("TRICS");
  context.subscriptions.push(diagnostics, output);

  context.subscriptions.push(
    vscode.commands.registerCommand("trics.analyze", () => runAnalysis(true)),
    vscode.commands.registerCommand("trics.refreshDiagnostics", () => refreshDiagnostics(false)),
    vscode.commands.registerCommand("trics.changeImpact", () => showImpact()),
    vscode.commands.registerCommand("trics.showFindings", () => runEditor(false)),
    vscode.commands.registerCommand("trics.openDashboard", () => openDashboard()),
    vscode.commands.registerCommand("trics.doctor", () => doctor()),
    vscode.workspace.onDidSaveTextDocument((document) => {
      if (vscode.workspace.getConfiguration("trics").get("analyzeOnSave", false)) {
        clearTimeout(timer);
        timer = setTimeout(() => refreshDiagnostics(true), 800);
        void document;
      }
    })
  );
}

function deactivate() {
  if (diagnostics) diagnostics.dispose();
}

function workspaceFolder() {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    throw new Error("Open a folder before running TRICS.");
  }
  return folders[0].uri.fsPath;
}

function configuration() {
  return vscode.workspace.getConfiguration("trics");
}

function invoke(args, cwd) {
  const config = configuration();
  const binary = config.get("binaryPath", "trics");
  const extra = config.get("extraArgs", []);
  const finalArgs = [...extra, ...args];
  return new Promise((resolve, reject) => {
    cp.execFile(
      binary,
      finalArgs,
      {
        cwd: cwd || workspaceFolder(),
        windowsHide: true,
        timeout: 10 * 60 * 1000,
        maxBuffer: 64 * 1024 * 1024,
        shell: false,
      },
      (error, stdout, stderr) => {
        if (error) {
          if (error.code === "ENOENT") {
            reject(new Error(
              `TRICS binary not found (${binary}). Install it, add it to PATH, or set trics.binaryPath.`
            ));
            return;
          }
          // Findings can make the CLI exit 1; preserve stdout when it is JSON.
          if (stdout && stdout.trim().startsWith("{")) {
            resolve({ stdout, stderr, code: error.code });
            return;
          }
          reject(new Error(`${error.message}\n${stderr || ""}`.trim()));
          return;
        }
        resolve({ stdout, stderr, code: 0 });
      }
    );
  });
}

async function runEditor(runAnalyze) {
  const args = ["editor"];
  if (runAnalyze) args.push("--analyze");
  try {
    const { stdout } = await invoke(args);
    const payload = JSON.parse(stdout);
    if (!payload || payload.protocol_version !== PROTOCOL_VERSION) {
      throw new Error("Unsupported TRICS editor protocol version. Update the extension or TRICS.");
    }
    applyDiagnostics(payload);
    return payload;
  } catch (error) {
    diagnostics.clear();
    throw error;
  }
}

function applyDiagnostics(payload) {
  const byFile = new Map();
  for (const item of payload.diagnostics || []) {
    if (item.suppressed) continue;
    const file = path.isAbsolute(item.file) ? item.file : path.join(payload.root, item.file);
    const line = Math.max(0, (item.line || 1) - 1);
    const character = Math.max(0, (item.column || 1) - 1);
    const range = new vscode.Range(line, character, line, character + 200);
    const severity = mapSeverity(item.severity);
    const diagnostic = new vscode.Diagnostic(range, `${item.message}\n${item.remediation || ""}`.trim(), severity);
    diagnostic.source = `TRICS/${item.engine}`;
    diagnostic.code = item.rule_id;
    if (!byFile.has(file)) byFile.set(file, []);
    byFile.get(file).push(diagnostic);
  }
  diagnostics.clear();
  for (const [file, items] of byFile) {
    diagnostics.set(vscode.Uri.file(file), items);
  }
  output.appendLine(
    `${payload.summary} — ${byFile.size} file(s) with diagnostics (${payload.diagnostics.length} total, protocol v${payload.protocol_version})`
  );
}

function mapSeverity(severity) {
  switch ((severity || "").toLowerCase()) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    case "low":
      return vscode.DiagnosticSeverity.Information;
    default:
      return vscode.DiagnosticSeverity.Hint;
  }
}

async function refreshDiagnostics(runAnalyze) {
  try {
    const payload = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Window, title: "TRICS: scanning" },
      () => runEditor(runAnalyze)
    );
    vscode.window.setStatusBarMessage(
      `TRICS: ${payload.diagnostics.filter((entry) => !entry.suppressed).length} diagnostic(s)`,
      4000
    );
  } catch (error) {
    showError(error);
  }
}

async function runAnalysis(full) {
  try {
    const args = ["analyze", ".", "--changed"];
    if (full) args.push("--no-images");
    const { stdout, stderr } = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: "TRICS: analyzing project", cancellable: false },
      () => invoke(args)
    );
    output.clear();
    output.appendLine(stdout);
    if (stderr) output.appendLine(stderr);
    await runEditor(false);
    vscode.window.showInformationMessage("TRICS analysis complete. Findings are in the Problems panel.");
  } catch (error) {
    showError(error);
  }
}

async function showImpact() {
  try {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showWarningMessage("Open a file to inspect change impact.");
      return;
    }
    const root = workspaceFolder();
    const relative = path.relative(root, editor.document.uri.fsPath).replace(/\\/g, "/");
    const { stdout } = await invoke(["atlas", "impact", "--file", relative], root);
    output.clear();
    output.appendLine(stdout);
    output.show(true);
  } catch (error) {
    showError(error);
  }
}

async function doctor() {
  try {
    const { stdout, stderr } = await invoke(["doctor"], undefined);
    output.clear();
    output.appendLine(stdout);
    if (stderr) output.appendLine(stderr);
    output.show(true);
    try {
      const parsed = JSON.parse(stdout);
      if (parsed && parsed.ok === false) {
        vscode.window.showWarningMessage("TRICS doctor found an issue. See the TRICS output channel.");
      }
    } catch (_) {
      // Human output is fine; the channel contains it.
    }
  } catch (error) {
    showError(error);
  }
}

function openDashboard() {
  try {
    const terminal = vscode.window.createTerminal({ name: "TRICS", cwd: workspaceFolder() });
    terminal.show();
    const binary = configuration().get("binaryPath", "trics");
    terminal.sendText(`${quote(binary)} tui`, true);
  } catch (error) {
    showError(error);
  }
}

function quote(value) {
  if (!/[\s"]/.test(value)) return value;
  return `"${value.replace(/"/g, '\\"')}"`;
}

function showError(error) {
  const message = error instanceof Error ? error.message : String(error);
  output.appendLine(`ERROR: ${message}`);
  output.show(true);
  vscode.window.showErrorMessage(`TRICS: ${message}`);
}

module.exports = { activate, deactivate };
