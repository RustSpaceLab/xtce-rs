'use strict';

const vscode = require('vscode');
const cp = require('child_process');

const REQUEST_TIMEOUT_MS = 10000;
const HEADER_SEPARATOR = Buffer.from('\r\n\r\n', 'ascii');

/**
 * Determines whether a VS Code TextDocument represents an OMG XTCE XML mission database.
 * @param {vscode.TextDocument | undefined} doc
 * @returns {boolean}
 */
function isXtceDocument(doc) {
  if (!doc) {
    return false;
  }
  if (doc.languageId === 'xtce-xml') {
    return true;
  }
  const fsPath = (doc.uri && doc.uri.fsPath) || '';
  if (fsPath.endsWith('.xtce.xml') || fsPath.endsWith('.xtce')) {
    return true;
  }
  if (doc.languageId === 'xml' || fsPath.endsWith('.xml')) {
    return doc.getText().includes('SpaceSystem');
  }
  return false;
}

/**
 * Converts an LSP Range to a VS Code Range.
 * @param {{ start: { line: number, character: number }, end: { line: number, character: number } }} range
 * @returns {vscode.Range}
 */
function toVscodeRange(range) {
  const startLine = (range && range.start && range.start.line) || 0;
  const startChar = (range && range.start && range.start.character) || 0;
  const endLine = (range && range.end && range.end.line) || startLine;
  const endChar = (range && range.end && range.end.character) || startChar;
  return new vscode.Range(
    new vscode.Position(startLine, startChar),
    new vscode.Position(endLine, endChar)
  );
}

/**
 * Maps an LSP DiagnosticSeverity number to vscode.DiagnosticSeverity.
 * @param {number | undefined} severity
 * @returns {vscode.DiagnosticSeverity}
 */
function toVscodeSeverity(severity) {
  switch (severity) {
    case 1:
      return vscode.DiagnosticSeverity.Error;
    case 2:
      return vscode.DiagnosticSeverity.Warning;
    case 3:
      return vscode.DiagnosticSeverity.Information;
    case 4:
      return vscode.DiagnosticSeverity.Hint;
    default:
      return vscode.DiagnosticSeverity.Error;
  }
}

/**
 * Maps an LSP SymbolKind number to vscode.SymbolKind.
 * @param {number | undefined} kind
 * @returns {vscode.SymbolKind}
 */
function toVscodeSymbolKind(kind) {
  switch (kind) {
    case 5:
      return vscode.SymbolKind.Class;
    case 8:
      return vscode.SymbolKind.Field;
    case 12:
      return vscode.SymbolKind.Function;
    case 23:
      return vscode.SymbolKind.Struct;
    default:
      return vscode.SymbolKind.Variable;
  }
}

/**
 * Maps an LSP CompletionItemKind number to vscode.CompletionItemKind.
 * @param {number | undefined} kind
 * @returns {vscode.CompletionItemKind}
 */
function toVscodeCompletionKind(kind) {
  switch (kind) {
    case 7:
      return vscode.CompletionItemKind.Class;
    case 8:
      return vscode.CompletionItemKind.Field;
    case 22:
    case 23:
      return vscode.CompletionItemKind.Struct;
    default:
      return vscode.CompletionItemKind.Reference;
  }
}

/**
 * Self-contained zero-dependency JSON-RPC 2.0 stdio client for `xtce lsp`.
 */
class XtceLspClient {
  /**
   * @param {vscode.DiagnosticCollection} diagnostics
   * @param {vscode.OutputChannel} output
   */
  constructor(diagnostics, output) {
    this.diagnostics = diagnostics;
    this.output = output;
    this.proc = null;
    this.buffer = Buffer.alloc(0);
    this.nextId = 1;
    /** @type {Map<number, { resolve: Function, reject: Function, timer: NodeJS.Timeout }>} */
    this.pending = new Map();
    /** @type {Set<string>} */
    this.openedUris = new Set();
    this.initialized = false;
    this.startingPromise = null;
    this.warnedMissingBinary = false;
  }

  getConfig() {
    const cfg = vscode.workspace.getConfiguration('xtceLsp');
    return {
      executablePath: cfg.get('executablePath', 'xtce'),
      trace: cfg.get('trace.server', 'off'),
    };
  }

  traceMessage(direction, message) {
    const { trace } = this.getConfig();
    if (trace === 'off') {
      return;
    }
    if (trace === 'verbose') {
      this.output.appendLine(`[${direction}] ${JSON.stringify(message)}`);
      return;
    }
    const label = message.method
      ? `method=${message.method}`
      : `response id=${message.id}`;
    this.output.appendLine(`[${direction}] ${label}`);
  }

  async ensureStarted() {
    if (this.initialized && this.proc && !this.proc.killed) {
      return true;
    }
    if (this.startingPromise) {
      return this.startingPromise;
    }
    this.startingPromise = this.start().finally(() => {
      this.startingPromise = null;
    });
    return this.startingPromise;
  }

  async start() {
    const { executablePath } = this.getConfig();
    this.output.appendLine(`Starting XTCE LSP server: ${executablePath} lsp`);

    let proc;
    try {
      proc = cp.spawn(executablePath, ['lsp'], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      this.reportSpawnFailure(executablePath, err);
      return false;
    }

    this.proc = proc;
    this.buffer = Buffer.alloc(0);
    this.openedUris.clear();

    proc.stdout.on('data', (chunk) => this.onData(chunk));
    proc.stderr.on('data', (chunk) => {
      this.output.appendLine(`[stderr] ${chunk.toString('utf8').trimEnd()}`);
    });
    proc.on('error', (err) => {
      this.reportSpawnFailure(executablePath, err);
      this.cleanupProcess();
    });
    proc.on('exit', (code, signal) => {
      this.output.appendLine(
        `XTCE LSP server exited (code=${code}, signal=${signal})`
      );
      this.cleanupProcess();
    });

    const workspaceFolders = vscode.workspace.workspaceFolders;
    const rootUri =
      workspaceFolders && workspaceFolders.length > 0
        ? workspaceFolders[0].uri.toString()
        : null;

    try {
      await this.sendRequest('initialize', {
        processId: process.pid,
        rootUri,
        capabilities: {
          textDocument: {
            hover: { contentFormat: ['markdown', 'plaintext'] },
            completion: { completionItem: { snippetSupport: false } },
          },
        },
      });
      this.sendNotification('initialized', {});
      this.initialized = true;
      return true;
    } catch (err) {
      this.output.appendLine(`Failed to initialize XTCE LSP: ${err.message}`);
      this.cleanupProcess();
      return false;
    }
  }

  reportSpawnFailure(executablePath, err) {
    this.output.appendLine(
      `Unable to launch "${executablePath} lsp": ${err.message}`
    );
    if (!this.warnedMissingBinary) {
      this.warnedMissingBinary = true;
      vscode.window.showWarningMessage(
        `XTCE LSP could not launch "${executablePath} lsp". Install xtce-cli (` +
          `cargo install xtce-cli) or set "xtceLsp.executablePath" in settings.`
      );
    }
  }

  cleanupProcess() {
    this.initialized = false;
    this.proc = null;
    this.buffer = Buffer.alloc(0);
    this.openedUris.clear();
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error('XTCE LSP server stopped'));
    }
    this.pending.clear();
  }

  async stop() {
    if (!this.proc) {
      return;
    }
    const proc = this.proc;
    try {
      if (this.initialized) {
        await Promise.race([
          this.sendRequest('shutdown', null),
          new Promise((resolve) => setTimeout(resolve, 1000)),
        ]);
        this.sendNotification('exit', null);
      }
    } catch (_) {
      // Ignore errors during shutdown
    }
    if (!proc.killed) {
      proc.kill();
    }
    this.cleanupProcess();
  }

  /**
   * Encodes and writes a Content-Length framed JSON-RPC message.
   * @param {object} message
   */
  writeFrame(message) {
    if (!this.proc || !this.proc.stdin || this.proc.stdin.destroyed) {
      throw new Error('XTCE LSP stdin is not available');
    }
    this.traceMessage('client -> server', message);
    const payload = Buffer.from(JSON.stringify(message), 'utf8');
    const header = Buffer.from(`Content-Length: ${payload.length}\r\n\r\n`, 'ascii');
    this.proc.stdin.write(Buffer.concat([header, payload]));
  }

  sendNotification(method, params) {
    if (!this.proc || !this.proc.stdin || this.proc.stdin.destroyed) {
      return;
    }
    const msg = { jsonrpc: '2.0', method };
    if (params !== null && params !== undefined) {
      msg.params = params;
    }
    try {
      this.writeFrame(msg);
    } catch (err) {
      this.output.appendLine(`Notification error (${method}): ${err.message}`);
    }
  }

  sendRequest(method, params) {
    const id = this.nextId++;
    const msg = { jsonrpc: '2.0', id, method };
    if (params !== null && params !== undefined) {
      msg.params = params;
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`LSP request "${method}" (id=${id}) timed out`));
      }, REQUEST_TIMEOUT_MS);

      this.pending.set(id, { resolve, reject, timer });
      try {
        this.writeFrame(msg);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  /**
   * Accumulates stdout bytes and dispatches complete Content-Length framed JSON-RPC messages.
   * @param {Buffer} chunk
   */
  onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (true) {
      const headerEnd = this.buffer.indexOf(HEADER_SEPARATOR);
      if (headerEnd === -1) {
        break;
      }

      const headerStr = this.buffer.subarray(0, headerEnd).toString('ascii');
      const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
      if (!match) {
        this.output.appendLine(`Malformed LSP header: ${headerStr}`);
        this.buffer = this.buffer.subarray(headerEnd + HEADER_SEPARATOR.length);
        continue;
      }

      const bodyLength = Number.parseInt(match[1], 10);
      const frameEnd = headerEnd + HEADER_SEPARATOR.length + bodyLength;
      if (this.buffer.length < frameEnd) {
        break;
      }

      const bodyStr = this.buffer
        .subarray(headerEnd + HEADER_SEPARATOR.length, frameEnd)
        .toString('utf8');
      this.buffer = this.buffer.subarray(frameEnd);

      try {
        const message = JSON.parse(bodyStr);
        this.handleMessage(message);
      } catch (err) {
        this.output.appendLine(`Failed to parse LSP JSON: ${err.message}`);
      }
    }
  }

  handleMessage(message) {
    this.traceMessage('server -> client', message);

    if (Object.prototype.hasOwnProperty.call(message, 'id') && !message.method) {
      const pending = this.pending.get(message.id);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(message.id);
        if (message.error) {
          pending.reject(
            new Error(message.error.message || JSON.stringify(message.error))
          );
        } else {
          pending.resolve(message.result);
        }
      }
      return;
    }

    if (message.method === 'textDocument/publishDiagnostics' && message.params) {
      this.handlePublishDiagnostics(message.params);
    }
  }

  handlePublishDiagnostics(params) {
    if (!params.uri) {
      return;
    }
    const uri = vscode.Uri.parse(params.uri);
    const items = Array.isArray(params.diagnostics) ? params.diagnostics : [];
    const vscodeDiagnostics = items.map((item) => {
      const diag = new vscode.Diagnostic(
        toVscodeRange(item.range),
        item.message || '',
        toVscodeSeverity(item.severity)
      );
      diag.source = item.source || 'xtce-lsp';
      return diag;
    });
    this.diagnostics.set(uri, vscodeDiagnostics);
  }

  /**
   * Ensures a document has been announced via `textDocument/didOpen`.
   * @param {vscode.TextDocument} doc
   * @returns {Promise<boolean>}
   */
  async ensureDocumentOpen(doc) {
    if (!(await this.ensureStarted())) {
      return false;
    }
    const uri = doc.uri.toString();
    if (!this.openedUris.has(uri)) {
      this.openedUris.add(uri);
      this.sendNotification('textDocument/didOpen', {
        textDocument: {
          uri,
          languageId: doc.languageId,
          version: doc.version,
          text: doc.getText(),
        },
      });
    }
    return true;
  }

  async notifyDocumentChanged(doc) {
    if (!(await this.ensureStarted())) {
      return;
    }
    const uri = doc.uri.toString();
    if (!this.openedUris.has(uri)) {
      await this.ensureDocumentOpen(doc);
      return;
    }
    this.sendNotification('textDocument/didChange', {
      textDocument: {
        uri,
        version: doc.version,
      },
      contentChanges: [{ text: doc.getText() }],
    });
  }

  notifyDocumentClosed(doc) {
    const uri = doc.uri.toString();
    this.openedUris.delete(uri);
    this.diagnostics.delete(doc.uri);
  }
}

/** @type {XtceLspClient | null} */
let activeClient = null;

/**
 * Activates the XTCE 1.2 Language Server extension.
 * @param {vscode.ExtensionContext} context
 */
function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('xtce-lsp');
  const output = vscode.window.createOutputChannel('XTCE LSP');
  const client = new XtceLspClient(diagnostics, output);
  activeClient = client;

  const selector = [
    { language: 'xtce-xml', scheme: 'file' },
    { language: 'xtce-xml', scheme: 'untitled' },
    { language: 'xml', scheme: 'file' },
    { language: 'xml', scheme: 'untitled' },
  ];

  // Sync already-open XTCE documents on activation.
  for (const doc of vscode.workspace.textDocuments) {
    if (isXtceDocument(doc)) {
      void client.ensureDocumentOpen(doc);
    }
  }

  context.subscriptions.push(
    diagnostics,
    output,

    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (isXtceDocument(doc)) {
        void client.ensureDocumentOpen(doc);
      }
    }),

    vscode.workspace.onDidChangeTextDocument((event) => {
      if (isXtceDocument(event.document)) {
        void client.notifyDocumentChanged(event.document);
      }
    }),

    vscode.workspace.onDidCloseTextDocument((doc) => {
      client.notifyDocumentClosed(doc);
    }),

    vscode.workspace.onDidChangeConfiguration(async (event) => {
      if (event.affectsConfiguration('xtceLsp.executablePath')) {
        client.warnedMissingBinary = false;
        await client.stop();
        for (const doc of vscode.workspace.textDocuments) {
          if (isXtceDocument(doc)) {
            await client.ensureDocumentOpen(doc);
          }
        }
      }
    }),

    vscode.languages.registerHoverProvider(selector, {
      async provideHover(document, position) {
        if (!isXtceDocument(document)) {
          return undefined;
        }
        if (!(await client.ensureDocumentOpen(document))) {
          return undefined;
        }
        try {
          const result = await client.sendRequest('textDocument/hover', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!result || !result.contents) {
            return undefined;
          }
          const markdown =
            typeof result.contents === 'string'
              ? result.contents
              : result.contents.value || '';
          if (!markdown) {
            return undefined;
          }
          return new vscode.Hover(new vscode.MarkdownString(markdown));
        } catch (err) {
          output.appendLine(`Hover error: ${err.message}`);
          return undefined;
        }
      },
    }),

    vscode.languages.registerDefinitionProvider(selector, {
      async provideDefinition(document, position) {
        if (!isXtceDocument(document)) {
          return undefined;
        }
        if (!(await client.ensureDocumentOpen(document))) {
          return undefined;
        }
        try {
          const result = await client.sendRequest('textDocument/definition', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!result || !result.uri || !result.range) {
            return undefined;
          }
          return new vscode.Location(
            vscode.Uri.parse(result.uri),
            toVscodeRange(result.range)
          );
        } catch (err) {
          output.appendLine(`Definition error: ${err.message}`);
          return undefined;
        }
      },
    }),

    vscode.languages.registerDocumentSymbolProvider(selector, {
      async provideDocumentSymbols(document) {
        if (!isXtceDocument(document)) {
          return [];
        }
        if (!(await client.ensureDocumentOpen(document))) {
          return [];
        }
        try {
          const result = await client.sendRequest('textDocument/documentSymbol', {
            textDocument: { uri: document.uri.toString() },
          });
          if (!Array.isArray(result)) {
            return [];
          }
          return result.map((sym) => {
            const range = toVscodeRange(sym.range);
            const selectionRange = toVscodeRange(sym.selectionRange || sym.range);
            return new vscode.DocumentSymbol(
              sym.name || '',
              sym.detail || '',
              toVscodeSymbolKind(sym.kind),
              range,
              selectionRange
            );
          });
        } catch (err) {
          output.appendLine(`DocumentSymbol error: ${err.message}`);
          return [];
        }
      },
    }),

    vscode.languages.registerCompletionItemProvider(
      selector,
      {
        async provideCompletionItems(document, position) {
          if (!isXtceDocument(document)) {
            return [];
          }
          if (!(await client.ensureDocumentOpen(document))) {
            return [];
          }
          try {
            const result = await client.sendRequest('textDocument/completion', {
              textDocument: { uri: document.uri.toString() },
              position: { line: position.line, character: position.character },
            });
            const rawItems = Array.isArray(result)
              ? result
              : result && Array.isArray(result.items)
                ? result.items
                : [];
            return rawItems.map((raw) => {
              const item = new vscode.CompletionItem(
                raw.label || '',
                toVscodeCompletionKind(raw.kind)
              );
              if (raw.detail) {
                item.detail = raw.detail;
              }
              if (raw.documentation) {
                item.documentation =
                  typeof raw.documentation === 'string'
                    ? raw.documentation
                    : new vscode.MarkdownString(raw.documentation.value || '');
              }
              return item;
            });
          } catch (err) {
            output.appendLine(`Completion error: ${err.message}`);
            return [];
          }
        },
      },
      '"',
      '='
    )
  );
}

async function deactivate() {
  if (activeClient) {
    await activeClient.stop();
    activeClient = null;
  }
}

module.exports = {
  activate,
  deactivate,
};
