/**
 * TraceLens AI - Frontend Dashboard Application (UI/UX Upgrade).
 *
 * Implements client-side logic for the Intelligent Debugging & Learning Workspace:
 * - Real-time connection to backend REST API endpoints.
 * - Drag-and-drop and file-browser ZIP upload with staged progress feedback.
 * - Dynamic filtering and search across static findings by severity, rule, and file.
 * - Collapsible hierarchical file tree and Code Explorer with pure-DOM Python syntax highlighting.
 * - Multi-level pedagogical explanations (Beginner, Intermediate, Advanced) across all 6 sections.
 * - Interactive glossary access with clickable concept chips and pre-upload exploration.
 * - Smart fix preview cards with side-by-side comparisons, unified diffs, and manual-review alerts.
 * - Explicit user confirmation modal before fix application, atomic backup, and rollback.
 * - Concurrency protection preventing duplicate or overlapping in-flight actions.
 * - Defense-in-depth XSS protection: builds all dynamic UI via safe DOM nodes and textContent.
 * - Strict CSRF token management on all state-changing operations.
 */

(function () {
    'use strict';

    // -------------------------------------------------------------------------
    // Application State
    // -------------------------------------------------------------------------
    const state = {
        sessionId: null,
        csrfToken: null,
        projectName: '',
        projectData: null,
        extractedFiles: [],
        findings: [],
        proposals: [],
        appliedFixes: [],
        selectedFinding: null,
        activeTab: 'findings',
        pedagogyLevel: 'beginner',
        glossaryData: {},
        filterSeverity: 'all',
        filterRule: 'all',
        filterFile: 'all',
        searchQuery: '',
        graphQuery: '',
        isProcessingAction: false,
        activeViewerFile: null,
        activeViewerContent: '',
        containerAvailable: false,
        collapsedFolders: new Set(),
    };

    const RULE_CONCEPTS_MAP = {
        'mutable-default': ['mutable', 'default argument', 'scope'],
        'is-literal': ['identity', 'equality'],
        'bare-except': ['exception'],
        'undefined-variable': ['scope', 'namespace', 'shadowing'],
        'unused-import': ['namespace', 'ast'],
        'identical-comparison': ['equality', 'identity'],
        'unreachable-code': ['ast'],
    };

    // -------------------------------------------------------------------------
    // Safe DOM & Inline SVG Utilities (Zero-XSS Guarantee)
    // -------------------------------------------------------------------------
    const SVG_NS = 'http://www.w3.org/2000/svg';

    const ICON_PATHS = {
        check: ['M20 6L9 17l-5-5'],
        'check-circle': ['M22 11.08V12a10 10 0 1 1-5.93-9.14', 'M22 4L12 14.01l-3-3'],
        'x-circle': ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M15 9l-6 6', 'M9 9l6 6'],
        alert: ['M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z', 'M12 9v4', 'M12 17h.01'],
        info: ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M12 16v-4', 'M12 8h.01'],
        file: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z', 'M14 2v6h6'],
        'file-code': ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z', 'M14 2v6h6', 'M10 13l-2 2 2 2', 'M14 17l2-2-2-2'],
        folder: ['M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z'],
        chevron: ['M9 18l6-6-6-6'],
        book: ['M4 19.5A2.5 2.5 0 0 1 6.5 17H20', 'M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z'],
        wrench: ['M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z'],
        shield: ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', 'M9 12l2 2 4-4'],
        lock: ['M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z', 'M7 11V7a5 5 0 0 1 10 0v4'],
        undo: ['M3 7v6h6', 'M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13'],
        flask: ['M9 3h6', 'M10 3v5.5L4.5 18a2 2 0 0 0 1.7 3h11.6a2 2 0 0 0 1.7-3L14 8.5V3'],
        lightbulb: ['M9 18h6', 'M10 22h4', 'M15.09 14c.18-.98.65-1.74 1.41-2.5A4.65 4.65 0 0 0 18 8 6 6 0 0 0 6 8c0 1 .23 2.23 1.5 3.5A4.61 4.61 0 0 1 8.91 14'],
        refresh: ['M23 4v6h-6', 'M1 20v-6h6', 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15'],
        arrowRight: ['M5 12h14', 'M12 5l7 7-7 7'],
    };

    function svgIcon(name, size = 14) {
        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '1.8');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');

        const paths = ICON_PATHS[name] || ICON_PATHS.info;
        paths.forEach((d) => {
            const path = document.createElementNS(SVG_NS, 'path');
            path.setAttribute('d', d);
            svg.appendChild(path);
        });
        return svg;
    }

    function el(tag, options = {}) {
        const element = document.createElement(tag);
        if (options.className) element.className = options.className;
        if (options.text !== undefined && options.text !== null) {
            element.textContent = String(options.text);
        }
        if (options.attrs) {
            for (const [k, v] of Object.entries(options.attrs)) {
                if (v !== undefined && v !== null) {
                    element.setAttribute(k, String(v));
                }
            }
        }
        if (options.children) {
            for (const child of options.children) {
                if (child instanceof Node) {
                    element.appendChild(child);
                }
            }
        }
        if (options.events) {
            for (const [event, handler] of Object.entries(options.events)) {
                element.addEventListener(event, handler);
            }
        }
        return element;
    }

    function clearElement(element) {
        while (element.firstChild) {
            element.removeChild(element.firstChild);
        }
    }

    // -------------------------------------------------------------------------
    // Pure-DOM Python Syntax Highlighter (Zero-XSS)
    // -------------------------------------------------------------------------
    const PY_KEYWORDS = new Set([
        'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await',
        'break', 'class', 'continue', 'def', 'del', 'elif', 'else', 'except',
        'finally', 'for', 'from', 'global', 'if', 'import', 'in', 'is',
        'lambda', 'nonlocal', 'not', 'or', 'pass', 'raise', 'return', 'try',
        'while', 'with', 'yield',
    ]);

    const PY_BUILTINS = new Set([
        'abs', 'all', 'any', 'bool', 'dict', 'enumerate', 'Exception', 'float',
        'int', 'isinstance', 'len', 'list', 'map', 'max', 'min', 'open',
        'print', 'range', 'set', 'sorted', 'str', 'sum', 'tuple', 'type', 'zip',
        'ValueError', 'TypeError', 'KeyError', 'ZeroDivisionError', 'IndexError',
    ]);

    const PY_TOKEN_REGEX = /(#.*$|"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|@[A-Za-z_][A-Za-z0-9_.]*|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/gm;

    function appendHighlightedPythonLine(targetEl, lineText) {
        if (!lineText) return;
        PY_TOKEN_REGEX.lastIndex = 0;
        let lastIndex = 0;
        let match;

        while ((match = PY_TOKEN_REGEX.exec(lineText)) !== null) {
            if (match.index > lastIndex) {
                targetEl.appendChild(document.createTextNode(lineText.slice(lastIndex, match.index)));
            }

            const token = match[0];
            let cls = null;

            if (token.startsWith('#')) {
                cls = 'py-comment';
            } else if (token.startsWith('"') || token.startsWith("'")) {
                cls = 'py-str';
            } else if (token.startsWith('@')) {
                cls = 'py-dec';
            } else if (/^\d/.test(token)) {
                cls = 'py-num';
            } else if (PY_KEYWORDS.has(token)) {
                cls = 'py-kw';
            } else if (PY_BUILTINS.has(token)) {
                cls = 'py-builtin';
            }

            if (cls) {
                targetEl.appendChild(el('span', { className: cls, text: token }));
            } else {
                targetEl.appendChild(document.createTextNode(token));
            }
            lastIndex = PY_TOKEN_REGEX.lastIndex;
        }

        if (lastIndex < lineText.length) {
            targetEl.appendChild(document.createTextNode(lineText.slice(lastIndex)));
        }
    }

    function appendHighlightedPythonBlock(targetEl, codeText) {
        const lines = String(codeText || '').split('\n');
        lines.forEach((line, idx) => {
            appendHighlightedPythonLine(targetEl, line);
            if (idx < lines.length - 1) {
                targetEl.appendChild(document.createTextNode('\n'));
            }
        });
    }

    // -------------------------------------------------------------------------
    // Toast Notifications
    // -------------------------------------------------------------------------
    function showToast(type, message) {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const iconName =
            type === 'success'
                ? 'check-circle'
                : type === 'error'
                    ? 'x-circle'
                    : type === 'warning'
                        ? 'alert'
                        : 'info';

        const iconWrap = el('span', { className: 'toast-icon', children: [svgIcon(iconName, 16)] });
        const msgEl = el('span', { text: message });
        const closeBtn = el('button', {
            className: 'toast-close',
            attrs: { type: 'button', 'aria-label': 'Dismiss notification' },
            text: '×',
        });

        const toast = el('div', {
            className: `toast toast-${type}`,
            attrs: { role: 'status' },
            children: [iconWrap, msgEl, closeBtn],
        });

        closeBtn.addEventListener('click', () => {
            if (toast.parentNode) toast.parentNode.removeChild(toast);
        });

        container.appendChild(toast);
        setTimeout(() => {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 4800);
    }

    // -------------------------------------------------------------------------
    // Modal Helpers
    // -------------------------------------------------------------------------
    function showGlossaryModal(term) {
        const modal = document.getElementById('glossary-modal');
        const termEl = document.getElementById('glossary-modal-term');
        const defEl = document.getElementById('glossary-modal-def');
        if (!modal || !termEl || !defEl) return;

        const cleanTerm = term.toLowerCase().trim();
        const def = state.glossaryData[cleanTerm] || 'Concept definition not found in glossary.';

        termEl.textContent = term;
        defEl.textContent = def;
        modal.style.display = 'flex';
        const dismissBtn = document.getElementById('glossary-modal-dismiss');
        if (dismissBtn) dismissBtn.focus();
    }

    function hideGlossaryModal() {
        const modal = document.getElementById('glossary-modal');
        if (modal) modal.style.display = 'none';
    }

    function showConfirmFixModal(proposal, onConfirmed) {
        const modal = document.getElementById('confirm-modal');
        const fileEl = document.getElementById('confirm-modal-file');
        const summaryEl = document.getElementById('confirm-modal-summary');
        const proceedBtn = document.getElementById('confirm-modal-proceed');
        if (!modal || !fileEl || !summaryEl || !proceedBtn) return;

        fileEl.textContent = `${proposal.file_path} (Line ${proposal.line_number || 'N/A'}) — Rule: ${proposal.rule_id}`;
        clearElement(summaryEl);

        if (proposal.original_code && proposal.suggested_code) {
            summaryEl.appendChild(
                el('div', {
                    className: 'diff-line diff-del',
                    text: `- ${proposal.original_code}`,
                })
            );
            summaryEl.appendChild(
                el('div', {
                    className: 'diff-line diff-add',
                    text: `+ ${proposal.suggested_code}`,
                })
            );
        } else if (proposal.diff) {
            const previewLines = proposal.diff.split('\n').slice(0, 10);
            previewLines.forEach((l) => {
                let cls = 'diff-line';
                if (l.startsWith('+')) cls += ' diff-add';
                else if (l.startsWith('-')) cls += ' diff-del';
                else if (l.startsWith('@')) cls += ' diff-info';
                summaryEl.appendChild(el('div', { className: cls, text: l }));
            });
        } else {
            summaryEl.appendChild(el('div', { text: proposal.reason || 'Apply automated fix proposal.' }));
        }

        proceedBtn.onclick = () => {
            modal.style.display = 'none';
            onConfirmed();
        };

        modal.style.display = 'flex';
        proceedBtn.focus();
    }

    function hideConfirmFixModal() {
        const modal = document.getElementById('confirm-modal');
        if (modal) modal.style.display = 'none';
    }

    // -------------------------------------------------------------------------
    // API Client
    // -------------------------------------------------------------------------
    const api = {
        async getSystemStatus() {
            if (window.location.protocol === 'file:') {
                return {
                    success: false,
                    static_fallback: true,
                    error: 'Opened directly from filesystem without backend server.',
                };
            }
            try {
                const res = await fetch('/api/system/status', { cache: 'no-store' });
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const data = await res.json();
                if (!data || data.success !== true || data.status !== 'online') {
                    throw new Error(data?.error || 'Backend reported non-online status');
                }
                return data;
            } catch (err) {
                return { success: false, error: err.message };
            }
        },

        async uploadArchive(file, onProgress) {
            const formData = new FormData();
            formData.append('file', file, file.name);

            return new Promise((resolve, reject) => {
                const xhr = new XMLHttpRequest();
                xhr.open('POST', '/api/upload', true);

                xhr.upload.onprogress = (evt) => {
                    if (evt.lengthComputable && typeof onProgress === 'function') {
                        const pct = Math.min(60, Math.round((evt.loaded / evt.total) * 55) + 10);
                        onProgress(pct, 'Uploading project archive...');
                    }
                };

                xhr.upload.onload = () => {
                    if (typeof onProgress === 'function') {
                        onProgress(78, 'Extracting archive, scanning secrets, and analyzing AST...');
                    }
                };

                xhr.onload = () => {
                    try {
                        const data = JSON.parse(xhr.responseText || '{}');
                        if (xhr.status >= 200 && xhr.status < 300 && data.success) {
                            resolve(data);
                        } else {
                            reject(new Error(data.error || `Upload failed with HTTP ${xhr.status}`));
                        }
                    } catch (parseErr) {
                        reject(new Error(`Invalid server response (HTTP ${xhr.status})`));
                    }
                };

                xhr.onerror = () => {
                    updateServerStatus({ success: false, error: 'Backend connection failed' });
                    reject(new Error('Network error while uploading project archive.'));
                };

                xhr.send(formData);
            });
        },

        async getAnalysis(refresh = false) {
            if (!state.sessionId) return null;
            const res = await fetch(`/api/project/${state.sessionId}/analysis?refresh=${refresh}`);
            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to fetch analysis');
            }
            return data;
        },

        async getFileContent(filePath) {
            if (!state.sessionId) return null;
            const res = await fetch(`/api/project/${state.sessionId}/file?path=${encodeURIComponent(filePath)}`);
            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || `Failed reading file: ${filePath}`);
            }
            return data;
        },

        async getPedagogy(ruleId, level = 'beginner') {
            const res = await fetch(`/api/pedagogy/${encodeURIComponent(ruleId)}?level=${encodeURIComponent(level)}`);
            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || `Failed fetching explanation for ${ruleId}`);
            }
            return data.explanation;
        },

        async getGlossary() {
            const res = await fetch('/api/pedagogy/glossary');
            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed fetching glossary');
            }
            return data.glossary;
        },

        async applyFix(proposal, proposalIndex = null) {
            if (!state.sessionId || !state.csrfToken) {
                throw new Error('Active session and CSRF token required');
            }

            const payload = {
                file_path: proposal.file_path,
                rule_id: proposal.rule_id,
                line_number: proposal.line_number,
                original_hash: proposal.original_hash,
                confirm: true,
            };
            if (proposalIndex != null) {
                payload.proposal_index = proposalIndex;
            }

            const res = await fetch(`/api/project/${state.sessionId}/fix/apply`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': state.csrfToken,
                },
                body: JSON.stringify(payload),
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to apply fix');
            }
            return data;
        },

        async rollbackFix(appliedTarget) {
            if (!state.sessionId || !state.csrfToken) {
                throw new Error('Active session and CSRF token required');
            }

            const res = await fetch(`/api/project/${state.sessionId}/fix/rollback`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': state.csrfToken,
                },
                body: JSON.stringify({
                    file_path: appliedTarget.file_path,
                    rule_id: appliedTarget.rule_id,
                    line_number: appliedTarget.line_number,
                    original_hash: appliedTarget.original_hash,
                }),
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to rollback fix');
            }
            return data;
        },

        async verifyFix(proposal, proposalIndex = null) {
            if (!state.sessionId || !state.csrfToken) {
                throw new Error('Active session and CSRF token required');
            }

            const payload = {
                file_path: proposal.file_path,
                rule_id: proposal.rule_id,
                line_number: proposal.line_number,
                original_hash: proposal.original_hash,
            };
            if (proposalIndex != null) {
                payload.proposal_index = proposalIndex;
            }

            const res = await fetch(`/api/project/${state.sessionId}/fix/verify`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': state.csrfToken,
                },
                body: JSON.stringify(payload),
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to verify fix');
            }
            return data;
        },

        async deleteSession() {
            if (!state.sessionId) return;
            try {
                await fetch(`/api/project/${state.sessionId}`, {
                    method: 'DELETE',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': state.csrfToken,
                    },
                    body: JSON.stringify({ csrf_token: state.csrfToken }),
                });
            } catch (err) {
                // Ignore failure on cleanup
            }
        },
    };

    // -------------------------------------------------------------------------
    // UI Rendering Functions
    // -------------------------------------------------------------------------
    function updateServerStatus(statusData) {
        const pill = document.getElementById('server-status-pill');
        const dot = document.getElementById('status-dot');
        const text = document.getElementById('status-text');
        if (!dot || !text) return;

        if (statusData && statusData.static_fallback) {
            state.containerAvailable = false;
            dot.className = 'status-dot status-checking';
            text.textContent = 'Static Mode';
            if (pill) {
                pill.title = 'Static file view — start the Python backend server to inspect projects.';
            }
            return;
        }

        if (statusData && statusData.success === true && statusData.status === 'online') {
            state.containerAvailable = statusData.container_isolation_available === true;
            dot.className = 'status-dot status-online';
            text.textContent = 'Server Online';
            if (pill) {
                pill.title = state.containerAvailable
                    ? `Backend connected • Container sandbox ready (${statusData.container_runtime || 'active'})`
                    : 'Backend connected • Static AST analysis & safe fixes active (Docker/Podman not installed for container test runs)';
            }
        } else {
            state.containerAvailable = false;
            dot.className = 'status-dot status-offline';
            text.textContent = 'Offline / Reconnecting';
            if (pill) {
                pill.title = statusData?.error
                    ? `Backend unavailable (${statusData.error}) — attempting to reconnect`
                    : 'Backend unavailable — attempting to reconnect';
            }
        }
    }

    function resetCodeViewer() {
        const activePathEl = document.getElementById('active-file-path');
        const linesPill = document.getElementById('active-file-lines');
        const copyBtn = document.getElementById('copy-file-btn');
        const statusBadge = document.getElementById('active-file-status');
        const codeViewer = document.getElementById('code-viewer');

        if (activePathEl) activePathEl.textContent = 'No file selected';
        if (linesPill) {
            linesPill.style.display = 'none';
            linesPill.textContent = '0 lines';
        }
        if (copyBtn) copyBtn.style.display = 'none';
        if (statusBadge) statusBadge.textContent = 'Ready';
        if (codeViewer) {
            clearElement(codeViewer);
            codeViewer.appendChild(
                el('code', {
                    attrs: { id: 'code-content' },
                    text: 'Select a file from the explorer on the left to inspect its source code.',
                })
            );
        }
    }

    function clearProjectSessionState() {
        state.sessionId = null;
        state.csrfToken = null;
        state.projectName = '';
        state.projectData = null;
        state.extractedFiles = [];
        state.findings = [];
        state.proposals = [];
        state.appliedFixes = [];
        state.selectedFinding = null;
        state.activeViewerFile = null;
        state.activeViewerContent = '';
        state.filterSeverity = 'all';
        state.filterRule = 'all';
        state.filterFile = 'all';
        state.searchQuery = '';
        state.graphQuery = '';
        state.collapsedFolders.clear();

        const sevSelect = document.getElementById('filter-severity');
        const searchInput = document.getElementById('filter-search');
        const graphInput = document.getElementById('graph-search');
        const projectNameEl = document.getElementById('project-name');
        if (sevSelect) sevSelect.value = 'all';
        if (searchInput) searchInput.value = '';
        if (graphInput) graphInput.value = '';
        if (projectNameEl) projectNameEl.textContent = 'No project';

        resetCodeViewer();
    }

    function renderDashboard() {
        const welcome = document.getElementById('welcome-panel');
        const dashboard = document.getElementById('dashboard-container');
        const statsRow = document.getElementById('stats-row');
        const secretBanner = document.getElementById('secret-alert-banner');
        const projectIndicator = document.getElementById('project-indicator');
        const projectNameEl = document.getElementById('project-name');
        const resetBtn = document.getElementById('reset-session-btn');
        const sidebarFiles = document.getElementById('sidebar-file-section');

        if (!state.sessionId) {
            if (state.activeTab === 'glossary') {
                if (welcome) welcome.style.display = 'none';
                if (dashboard) dashboard.style.display = 'flex';
                if (statsRow) statsRow.style.display = 'none';
                if (secretBanner) secretBanner.style.display = 'none';
            } else {
                if (welcome) welcome.style.display = 'flex';
                if (dashboard) dashboard.style.display = 'none';
            }
            if (projectIndicator) projectIndicator.style.display = 'none';
            if (resetBtn) resetBtn.style.display = 'none';
            if (sidebarFiles) sidebarFiles.style.display = 'none';

            renderStatistics();
            renderSecretBanner();
            renderAppliedFixesBar();
            renderFileTree();
            populateFilterDropdowns();
            renderFilteredFindings();
            renderFindingDetail(null);
            renderDependencyGraph();
            return;
        }

        if (welcome) welcome.style.display = 'none';
        if (dashboard) dashboard.style.display = 'flex';
        if (statsRow) statsRow.style.display = 'grid';
        if (projectIndicator) projectIndicator.style.display = 'flex';
        if (resetBtn) resetBtn.style.display = 'inline-flex';
        if (sidebarFiles) sidebarFiles.style.display = 'block';

        if (projectNameEl) {
            projectNameEl.textContent = state.projectName || 'Uploaded Project';
        }

        renderStatistics();
        renderSecretBanner();
        renderAppliedFixesBar();
        renderFileTree();
        populateFilterDropdowns();
        renderFilteredFindings();
        renderDependencyGraph();
    }

    function renderStatistics() {
        const analysis = state.projectData?.analysis || {};
        const secrets = state.projectData?.secrets || {};
        const summary = analysis.summary || {};

        const totalFiles = state.extractedFiles.length;
        const errors = summary.errors_count || 0;
        const warnings = summary.warnings_count || 0;
        const secretsCount = secrets.total_findings || 0;
        const cycleCount = (analysis.circular_imports || []).length;

        const valFiles = document.getElementById('val-total-files');
        const valErrors = document.getElementById('val-errors');
        const valWarnings = document.getElementById('val-warnings');
        const valSecrets = document.getElementById('val-secrets');
        const valCycles = document.getElementById('val-cycles');
        const navCount = document.getElementById('nav-findings-count');
        const cycleBadge = document.getElementById('nav-cycle-count');

        if (valFiles) valFiles.textContent = String(totalFiles);
        if (valErrors) valErrors.textContent = String(errors);
        if (valWarnings) valWarnings.textContent = String(warnings);
        if (valSecrets) valSecrets.textContent = String(secretsCount);
        if (valCycles) valCycles.textContent = String(cycleCount);

        const totalFindings = (analysis.findings || []).length;
        if (navCount) navCount.textContent = String(totalFindings);

        if (cycleBadge) {
            if (cycleCount > 0) {
                cycleBadge.style.display = 'inline-block';
                cycleBadge.textContent = String(cycleCount);
            } else {
                cycleBadge.style.display = 'none';
            }
        }
    }

    function renderSecretBanner() {
        const banner = document.getElementById('secret-alert-banner');
        const badge = document.getElementById('secret-banner-badge');
        const list = document.getElementById('secret-findings-list');
        if (!banner || !list) return;

        const secrets = state.projectData?.secrets || {};
        const findings = secrets.findings || [];

        if (findings.length === 0) {
            banner.style.display = 'none';
            clearElement(list);
            return;
        }

        banner.style.display = 'flex';
        if (badge) badge.textContent = `${findings.length} masked`;
        clearElement(list);

        findings.slice(0, 8).forEach((item) => {
            const loc = `${item.file_name || 'file'}:${item.line_number || '?'}`;
            const masked = item.masked_value || '***REDACTED***';
            list.appendChild(
                el('div', {
                    className: 'secret-item-chip',
                    children: [
                        el('span', { text: `${item.category || 'Secret'} (${loc})` }),
                        el('span', { className: 'secret-masked-pill', text: masked }),
                    ],
                })
            );
        });
    }

    function buildTreeStructure(paths) {
        const root = { folders: {}, files: [] };
        paths.forEach((fullPath) => {
            const parts = fullPath.split('/').filter(Boolean);
            let node = root;
            for (let i = 0; i < parts.length; i++) {
                const part = parts[i];
                if (i === parts.length - 1) {
                    node.files.push({ name: part, fullPath });
                } else {
                    if (!node.folders[part]) {
                        node.folders[part] = { folders: {}, files: [] };
                    }
                    node = node.folders[part];
                }
            }
        });
        return root;
    }

    function renderFileTree() {
        const container = document.getElementById('sidebar-file-tree');
        const countBadge = document.getElementById('sidebar-file-count');
        if (!container) return;

        clearElement(container);
        if (countBadge) countBadge.textContent = String(state.extractedFiles.length);

        const findingCountByFile = {};
        state.findings.forEach((f) => {
            if (f.file_name) {
                findingCountByFile[f.file_name] = (findingCountByFile[f.file_name] || 0) + 1;
            }
        });

        const tree = buildTreeStructure(state.extractedFiles);

        function renderNode(node, parentEl, prefix = '') {
            const folderNames = Object.keys(node.folders).sort();
            folderNames.forEach((folderName) => {
                const folderPath = prefix ? `${prefix}/${folderName}` : folderName;
                const isOpen = !state.collapsedFolders.has(folderPath);

                const folderWrapper = el('div', {
                    className: `tree-folder ${isOpen ? 'open' : ''}`,
                });

                const folderBtn = el('button', {
                    className: 'tree-folder-btn',
                    attrs: { type: 'button', 'aria-expanded': String(isOpen) },
                    children: [
                        el('span', { className: 'tree-chevron', children: [svgIcon('chevron', 12)] }),
                        svgIcon('folder', 13),
                        el('span', { className: 'file-tree-name', text: folderName }),
                    ],
                    events: {
                        click: () => {
                            const nowOpen = !folderWrapper.classList.contains('open');
                            folderWrapper.classList.toggle('open', nowOpen);
                            folderBtn.setAttribute('aria-expanded', String(nowOpen));
                            if (nowOpen) state.collapsedFolders.delete(folderPath);
                            else state.collapsedFolders.add(folderPath);
                        },
                    },
                });

                const childrenContainer = el('div', { className: 'tree-folder-children' });
                renderNode(node.folders[folderName], childrenContainer, folderPath);

                folderWrapper.appendChild(folderBtn);
                folderWrapper.appendChild(childrenContainer);
                parentEl.appendChild(folderWrapper);
            });

            node.files
                .slice()
                .sort((a, b) => a.name.localeCompare(b.name))
                .forEach(({ name, fullPath }) => {
                    const fCount = findingCountByFile[fullPath] || 0;
                    const isActive = state.activeViewerFile === fullPath;

                    const children = [
                        svgIcon(fullPath.endsWith('.py') ? 'file-code' : 'file', 13),
                        el('span', { className: 'file-tree-name', text: name }),
                    ];
                    if (fCount > 0) {
                        children.push(el('span', { className: 'file-tree-badge', text: String(fCount) }));
                    }

                    const item = el('button', {
                        className: `file-tree-item ${isActive ? 'active' : ''}`,
                        attrs: { type: 'button', role: 'treeitem', title: fullPath },
                        children,
                        events: {
                            click: () => {
                                document.querySelectorAll('.file-tree-item').forEach((n) => n.classList.remove('active'));
                                item.classList.add('active');
                                closeMobileSidebar();
                                openFileInViewer(fullPath);
                            },
                        },
                    });
                    parentEl.appendChild(item);
                });
        }

        renderNode(tree, container);
    }

    function populateFilterDropdowns() {
        const ruleSelect = document.getElementById('filter-rule');
        const fileSelect = document.getElementById('filter-file');

        if (ruleSelect) {
            const currentRule = ruleSelect.value;
            clearElement(ruleSelect);
            ruleSelect.appendChild(el('option', { attrs: { value: 'all' }, text: 'All Rule Types' }));

            const rulesSet = new Set();
            state.findings.forEach((f) => {
                if (f.rule_id) rulesSet.add(f.rule_id);
            });

            Array.from(rulesSet).sort().forEach((ruleId) => {
                ruleSelect.appendChild(el('option', { attrs: { value: ruleId }, text: ruleId }));
            });
            ruleSelect.value = rulesSet.has(currentRule) ? currentRule : 'all';
            state.filterRule = ruleSelect.value;
        }

        if (fileSelect) {
            const currentFile = fileSelect.value;
            clearElement(fileSelect);
            fileSelect.appendChild(el('option', { attrs: { value: 'all' }, text: 'All Files' }));

            state.extractedFiles.forEach((fp) => {
                fileSelect.appendChild(el('option', { attrs: { value: fp }, text: fp }));
            });
            fileSelect.value = state.extractedFiles.includes(currentFile) ? currentFile : 'all';
            state.filterFile = fileSelect.value;
        }
    }

    function updateFilterControlUI() {
        const hasFilters =
            state.filterSeverity !== 'all' ||
            state.filterRule !== 'all' ||
            state.filterFile !== 'all' ||
            Boolean(state.searchQuery.trim());

        const resetBtn = document.getElementById('btn-reset-filters');
        const clearSearchBtn = document.getElementById('filter-search-clear');
        if (resetBtn) resetBtn.style.display = hasFilters ? 'inline-flex' : 'none';
        if (clearSearchBtn) clearSearchBtn.style.display = state.searchQuery ? 'inline-block' : 'none';
    }

    function resetAllFilters() {
        state.filterSeverity = 'all';
        state.filterRule = 'all';
        state.filterFile = 'all';
        state.searchQuery = '';

        const sevSelect = document.getElementById('filter-severity');
        const ruleSelect = document.getElementById('filter-rule');
        const fileSelect = document.getElementById('filter-file');
        const searchInput = document.getElementById('filter-search');
        if (sevSelect) sevSelect.value = 'all';
        if (ruleSelect) ruleSelect.value = 'all';
        if (fileSelect) fileSelect.value = 'all';
        if (searchInput) searchInput.value = '';

        renderFilteredFindings();
    }

    function renderFilteredFindings() {
        const listContainer = document.getElementById('findings-list');
        const countText = document.getElementById('filtered-count-text');
        if (!listContainer) return;

        updateFilterControlUI();
        clearElement(listContainer);

        const filtered = state.findings.filter((f) => {
            if (state.filterSeverity !== 'all' && f.severity !== state.filterSeverity) {
                return false;
            }
            if (state.filterRule !== 'all' && f.rule_id !== state.filterRule) {
                return false;
            }
            if (state.filterFile !== 'all' && f.file_name !== state.filterFile) {
                return false;
            }
            if (state.searchQuery) {
                const q = state.searchQuery.toLowerCase();
                const text = `${f.rule_id} ${f.file_name} ${f.explanation || ''} ${f.code_evidence || ''}`.toLowerCase();
                if (!text.includes(q)) return false;
            }
            return true;
        });

        if (countText) {
            countText.textContent = `Showing ${filtered.length} of ${state.findings.length} issues`;
        }

        if (filtered.length === 0) {
            const isCleanProject = state.findings.length === 0;
            const emptyChildren = [
                el('div', {
                    className: 'placeholder-icon',
                    children: [svgIcon(isCleanProject ? 'check-circle' : 'info', 22)],
                }),
                el('h3', {
                    text: isCleanProject ? 'No Static Issues Detected' : 'No Matching Findings',
                }),
                el('p', {
                    text: isCleanProject
                        ? 'Great work! Multi-file AST inspection found zero defects in this archive.'
                        : 'Try adjusting your search query or severity/file filters.',
                }),
            ];

            if (!isCleanProject) {
                emptyChildren.push(
                    el('button', {
                        className: 'btn btn-secondary btn-sm',
                        attrs: { type: 'button' },
                        text: 'Reset Filters',
                        events: { click: resetAllFilters },
                    })
                );
            }

            listContainer.appendChild(
                el('div', {
                    className: 'empty-detail-placeholder',
                    children: emptyChildren,
                })
            );

            if (isCleanProject) {
                renderFindingDetail(null);
            }
            return;
        }

        filtered.forEach((finding) => {
            const isSelected =
                state.selectedFinding &&
                state.selectedFinding.file_name === finding.file_name &&
                state.selectedFinding.rule_id === finding.rule_id &&
                state.selectedFinding.line_number === finding.line_number;

            const item = el('button', {
                className: `finding-item ${isSelected ? 'active' : ''}`,
                attrs: {
                    type: 'button',
                    role: 'option',
                    'aria-selected': String(Boolean(isSelected)),
                },
                children: [
                    el('div', {
                        className: 'finding-item-header',
                        children: [
                            el('span', {
                                className: `badge badge-${finding.severity === 'error' ? 'error' : 'warning'}`,
                                text: finding.severity || 'warning',
                            }),
                            el('span', { className: 'finding-rule-id', text: finding.rule_id }),
                            el('span', {
                                className: 'finding-loc',
                                text: `${finding.file_name}${finding.line_number ? ':' + finding.line_number : ''}`,
                            }),
                        ],
                    }),
                    el('div', {
                        className: 'finding-snippet',
                        text: finding.code_evidence || finding.explanation || 'Potential code defect',
                    }),
                ],
                events: {
                    click: () => {
                        document.querySelectorAll('.finding-item').forEach((n) => {
                            n.classList.remove('active');
                            n.setAttribute('aria-selected', 'false');
                        });
                        item.classList.add('active');
                        item.setAttribute('aria-selected', 'true');
                        state.selectedFinding = finding;
                        renderFindingDetail(finding);
                    },
                },
            });
            listContainer.appendChild(item);
        });

        const stillPresent = filtered.some(
            (f) =>
                state.selectedFinding &&
                f.file_name === state.selectedFinding.file_name &&
                f.rule_id === state.selectedFinding.rule_id &&
                f.line_number === state.selectedFinding.line_number
        );

        if (!stillPresent && filtered.length > 0) {
            state.selectedFinding = filtered[0];
            renderFindingDetail(filtered[0]);
            const firstChild = listContainer.querySelector('.finding-item');
            if (firstChild) {
                firstChild.classList.add('active');
                firstChild.setAttribute('aria-selected', 'true');
            }
        }
    }

    async function renderFindingDetail(finding) {
        const placeholder = document.getElementById('empty-detail-placeholder');
        const detailCard = document.getElementById('finding-detail-card');
        if (!detailCard) return;

        if (!finding) {
            if (placeholder) placeholder.style.display = 'flex';
            detailCard.style.display = 'none';
            clearElement(detailCard);
            return;
        }

        if (placeholder) placeholder.style.display = 'none';
        detailCard.style.display = 'block';
        clearElement(detailCard);

        const header = el('div', {
            className: 'detail-header',
            children: [
                el('div', {
                    className: 'detail-title',
                    children: [
                        el('span', { className: 'detail-rule-name', text: finding.rule_id }),
                        el('div', {
                            className: 'detail-badges',
                            children: [
                                el('span', {
                                    className: `badge badge-${finding.severity === 'error' ? 'error' : 'warning'}`,
                                    text: finding.severity || 'warning',
                                }),
                                el('span', {
                                    className: 'badge badge-neutral',
                                    text: `${finding.certainty || 'definite'} certainty`,
                                }),
                            ],
                        }),
                    ],
                }),
                el('button', {
                    className: 'detail-file-link',
                    attrs: { type: 'button', title: 'Inspect this line in Code Explorer' },
                    children: [
                        svgIcon('file-code', 13),
                        el('span', { text: `${finding.file_name}:${finding.line_number || 1}` }),
                    ],
                    events: {
                        click: () => {
                            openFileInViewer(finding.file_name, finding.line_number);
                        },
                    },
                }),
            ],
        });

        const evidenceCodeEl = el('div', { className: 'evidence-content' });
        if (finding.code_evidence) {
            appendHighlightedPythonBlock(evidenceCodeEl, finding.code_evidence);
        } else {
            evidenceCodeEl.textContent = finding.explanation || 'No direct code snippet available.';
        }

        const evidenceBox = el('div', {
            className: 'evidence-box',
            children: [
                el('div', {
                    className: 'evidence-header',
                    children: [
                        el('span', { text: `SOURCE EVIDENCE — ${finding.file_name}` }),
                        el('span', { text: `Line ${finding.line_number || 'N/A'}` }),
                    ],
                }),
                el('div', {
                    className: 'evidence-code-row',
                    children: [
                        el('span', { className: 'evidence-lineno', text: String(finding.line_number || '-') }),
                        evidenceCodeEl,
                    ],
                }),
            ],
        });

        // Pedagogy Tabs Container
        const pedagogyContainer = el('div', { className: 'pedagogy-container' });
        const tabsBar = el('div', { className: 'pedagogy-tabs', attrs: { role: 'tablist' } });
        const contentArea = el('div', { className: 'pedagogy-content' });

        const levels = [
            { id: 'beginner', label: 'Beginner' },
            { id: 'intermediate', label: 'Intermediate' },
            { id: 'advanced', label: 'Advanced' },
        ];

        levels.forEach((lvl) => {
            const isActive = state.pedagogyLevel === lvl.id;
            const tabBtn = el('button', {
                className: `pedagogy-tab ${isActive ? 'active' : ''}`,
                attrs: {
                    type: 'button',
                    role: 'tab',
                    'aria-selected': String(isActive),
                },
                text: lvl.label,
                events: {
                    click: () => {
                        tabsBar.querySelectorAll('.pedagogy-tab').forEach((t) => {
                            t.classList.remove('active');
                            t.setAttribute('aria-selected', 'false');
                        });
                        tabBtn.classList.add('active');
                        tabBtn.setAttribute('aria-selected', 'true');
                        state.pedagogyLevel = lvl.id;
                        loadPedagogyExplanation(finding.rule_id, lvl.id, contentArea);
                    },
                },
            });
            tabsBar.appendChild(tabBtn);
        });

        pedagogyContainer.appendChild(tabsBar);
        pedagogyContainer.appendChild(contentArea);

        detailCard.appendChild(header);
        detailCard.appendChild(evidenceBox);
        detailCard.appendChild(pedagogyContainer);

        loadPedagogyExplanation(finding.rule_id, state.pedagogyLevel, contentArea);

        const proposalIndex = state.proposals.findIndex(
            (p) =>
                p.file_path === finding.file_name &&
                p.rule_id === finding.rule_id &&
                (finding.line_number == null || p.line_number === finding.line_number)
        );

        if (proposalIndex !== -1) {
            const proposal = state.proposals[proposalIndex];
            detailCard.appendChild(renderFixProposalCard(proposal, proposalIndex));
        }
    }

    function renderPedagogySkeleton(container) {
        clearElement(container);
        container.appendChild(
            el('div', {
                className: 'skeleton-stack',
                children: [
                    el('div', { className: 'skeleton-line w-40' }),
                    el('div', { className: 'skeleton-line w-90' }),
                    el('div', { className: 'skeleton-line w-75' }),
                    el('div', { className: 'skeleton-line h-block' }),
                ],
            })
        );
    }

    async function loadPedagogyExplanation(ruleId, level, container) {
        renderPedagogySkeleton(container);

        try {
            const exp = await api.getPedagogy(ruleId, level);
            clearElement(container);

            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'WHAT THIS MEANS' }),
                        el('p', { text: exp.what_it_means }),
                    ],
                })
            );

            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'WHY IT HAPPENS' }),
                        el('p', { text: exp.why_it_happens }),
                    ],
                })
            );

            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'PROGRAM IMPACT' }),
                        el('p', { text: exp.how_it_affects_program }),
                    ],
                })
            );

            if (exp.safe_example) {
                const codeBox = el('div', { className: 'ped-code' });
                appendHighlightedPythonBlock(codeBox, exp.safe_example);
                container.appendChild(
                    el('div', {
                        className: 'ped-section',
                        children: [
                            el('h4', { text: 'SAFE CORRECTED EXAMPLE' }),
                            codeBox,
                        ],
                    })
                );
            }

            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'HOW TO PREVENT IT' }),
                        el('p', { text: exp.how_to_prevent }),
                    ],
                })
            );

            container.appendChild(
                el('div', {
                    className: 'ped-takeaway',
                    children: [
                        el('h4', {
                            children: [
                                svgIcon('lightbulb', 13),
                                el('span', { text: 'KEY TAKEAWAY' }),
                            ],
                        }),
                        el('p', { text: exp.learning_takeaway }),
                    ],
                })
            );

            const relatedConcepts = RULE_CONCEPTS_MAP[ruleId] || [];
            if (relatedConcepts.length > 0) {
                const chipsContainer = el('div', { className: 'concept-chips-container' });
                chipsContainer.appendChild(el('span', { className: 'concept-chips-label', text: 'Related Concepts:' }));
                relatedConcepts.forEach((concept) => {
                    chipsContainer.appendChild(
                        el('button', {
                            className: 'concept-chip',
                            attrs: { type: 'button' },
                            children: [
                                svgIcon('book', 11),
                                el('span', { text: concept }),
                            ],
                            events: {
                                click: (e) => {
                                    e.preventDefault();
                                    showGlossaryModal(concept);
                                },
                            },
                        })
                    );
                });
                container.appendChild(chipsContainer);
            }
        } catch (err) {
            clearElement(container);
            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'Explanation' }),
                        el('p', { text: 'Explanation details could not be loaded.' }),
                    ],
                })
            );
        }
    }

    async function executeRollback(appliedTarget, triggerBtn = null, defaultLabel = 'Rollback to Backup') {
        if (state.isProcessingAction) return;
        state.isProcessingAction = true;
        const labelSpan = triggerBtn ? triggerBtn.querySelector('span') : null;
        if (triggerBtn) triggerBtn.disabled = true;
        if (labelSpan) labelSpan.textContent = 'Rolling back...';

        try {
            const res = await api.rollbackFix(appliedTarget);
            showToast('success', `Rolled back ${appliedTarget.file_path} (${appliedTarget.rule_id}) from verified backup.`);

            state.projectData.analysis = res.analysis;
            state.findings = res.analysis.findings || [];
            state.proposals = res.proposals || [];
            state.appliedFixes = res.applied_fixes || [];
            state.selectedFinding = {
                file_name: appliedTarget.file_path,
                rule_id: appliedTarget.rule_id,
                line_number: appliedTarget.line_number,
            };

            renderDashboard();

            if (state.activeViewerFile === appliedTarget.file_path) {
                openFileInViewer(appliedTarget.file_path, appliedTarget.line_number);
            }
        } catch (err) {
            showToast('error', err.message);
        } finally {
            state.isProcessingAction = false;
            if (triggerBtn) triggerBtn.disabled = false;
            if (labelSpan) labelSpan.textContent = defaultLabel;
        }
    }

    function renderAppliedFixesBar() {
        const detailPane = document.getElementById('finding-detail-pane');
        if (!detailPane) return;

        let bar = document.getElementById('applied-fixes-bar');
        const applied = state.appliedFixes || [];

        if (applied.length === 0) {
            if (bar) {
                bar.style.display = 'none';
                clearElement(bar);
            }
            return;
        }

        if (!bar) {
            bar = el('div', { className: 'applied-fixes-bar', attrs: { id: 'applied-fixes-bar' } });
            detailPane.insertBefore(bar, detailPane.firstChild);
        }

        bar.style.display = 'flex';
        clearElement(bar);

        bar.appendChild(
            el('div', {
                className: 'applied-fixes-title',
                children: [
                    svgIcon('check-circle', 14),
                    el('span', { text: 'Applied Fixes (Verified Backup Available)' }),
                ],
            })
        );

        const list = el('div', { className: 'applied-fixes-list' });
        applied.forEach((item) => {
            const locText = item.line_number != null
                ? `${item.file_path}:${item.line_number}`
                : item.file_path;

            const rbBtn = el('button', {
                className: 'btn btn-secondary btn-xs',
                attrs: {
                    type: 'button',
                    title: `Restore ${item.file_path} from verified .bak backup for ${item.rule_id}`,
                },
                children: [svgIcon('undo', 12), el('span', { text: `Rollback ${item.file_path}` })],
                events: {
                    click: () => executeRollback(item, rbBtn, `Rollback ${item.file_path}`),
                },
            });

            list.appendChild(
                el('div', {
                    className: 'applied-fix-row',
                    children: [
                        el('span', {
                            className: 'applied-fix-meta',
                            text: `${item.rule_id} at ${locText}`,
                        }),
                        rbBtn,
                    ],
                })
            );
        });
        bar.appendChild(list);
    }

    function renderFixProposalCard(proposal, proposalIndex) {
        const card = el('div', { className: 'fix-preview-card' });

        const header = el('div', {
            className: 'fix-preview-header',
            children: [
                el('h4', {
                    children: [
                        svgIcon('wrench', 14),
                        el('span', { text: 'Smart Fix Experience' }),
                    ],
                }),
                proposal.can_auto_fix
                    ? el('span', { className: 'badge badge-info', text: 'Automated Fix Available' })
                    : el('span', { className: 'badge badge-warning', text: 'Manual Review Required' }),
            ],
        });
        card.appendChild(header);

        if (proposal.can_auto_fix && proposal.original_code && proposal.suggested_code) {
            const sbs = el('div', { className: 'side-by-side-diff' });
            const origCol = el('div', {
                className: 'diff-column diff-original',
                children: [
                    el('div', {
                        className: 'diff-col-header',
                        children: [svgIcon('x-circle', 12), el('span', { text: 'Original Code (Before)' })],
                    }),
                    el('pre', { className: 'diff-code-content', text: proposal.original_code }),
                ],
            });
            const propCol = el('div', {
                className: 'diff-column diff-proposed',
                children: [
                    el('div', {
                        className: 'diff-col-header',
                        children: [svgIcon('check-circle', 12), el('span', { text: 'Proposed Fix (After)' })],
                    }),
                    el('pre', { className: 'diff-code-content', text: proposal.suggested_code }),
                ],
            });
            sbs.appendChild(origCol);
            sbs.appendChild(propCol);
            card.appendChild(sbs);
        }

        if (proposal.diff) {
            const diffBox = el('div', { className: 'fix-diff-container' });
            const lines = proposal.diff.split('\n');
            lines.forEach((l) => {
                let cls = 'diff-line';
                if (l.startsWith('+')) cls += ' diff-add';
                else if (l.startsWith('-')) cls += ' diff-del';
                else if (l.startsWith('@')) cls += ' diff-info';
                diffBox.appendChild(el('div', { className: cls, text: l }));
            });
            card.appendChild(diffBox);
        }

        if (proposal.reason || proposal.risks) {
            const metaNotes = el('div', { className: 'fix-meta-notes' });
            if (proposal.reason) {
                metaNotes.appendChild(
                    el('p', {
                        className: 'fix-reason',
                        children: [
                            el('strong', { text: 'Why this change works: ' }),
                            document.createTextNode(proposal.reason),
                        ],
                    })
                );
            }
            if (proposal.risks) {
                metaNotes.appendChild(
                    el('p', {
                        className: 'fix-risks',
                        children: [
                            el('strong', { text: 'Considerations & Risks: ' }),
                            document.createTextNode(proposal.risks),
                        ],
                    })
                );
            }
            card.appendChild(metaNotes);
        }

        if (!proposal.can_auto_fix) {
            const manualCard = el('div', {
                className: 'manual-review-card',
                children: [
                    el('div', {
                        className: 'manual-review-title',
                        children: [
                            svgIcon('alert', 15),
                            el('span', { text: 'Manual Review Required for Safe Resolution' }),
                        ],
                    }),
                    el('div', {
                        className: 'manual-review-body',
                        children: [
                            el('p', {
                                text:
                                    proposal.manual_review_note ||
                                    'This defect cannot be resolved automatically without potentially altering your program logic.',
                            }),
                        ],
                    }),
                ],
            });
            card.appendChild(manualCard);
        }

        if (proposal.can_auto_fix) {
            const actions = el('div', { className: 'fix-actions' });
            const matchingApplied = (state.appliedFixes || []).find(
                (af) =>
                    af.file_path === proposal.file_path &&
                    af.rule_id === proposal.rule_id &&
                    (proposal.line_number == null || af.line_number === proposal.line_number)
            );

            if (!matchingApplied) {
                const applyBtn = el('button', {
                    className: 'btn btn-primary btn-sm',
                    attrs: { type: 'button' },
                    children: [svgIcon('check', 14), el('span', { text: 'Review & Apply Safe Fix' })],
                    events: {
                        click: () => {
                            if (state.isProcessingAction) return;

                            showConfirmFixModal(proposal, async () => {
                                if (state.isProcessingAction) return;
                                state.isProcessingAction = true;
                                applyBtn.disabled = true;
                                const labelSpan = applyBtn.querySelector('span');
                                if (labelSpan) labelSpan.textContent = 'Applying...';

                                try {
                                    const res = await api.applyFix(proposal, proposalIndex);
                                    showToast('success', `Fix applied to ${proposal.file_path} with backup saved.`);

                                    state.projectData.analysis = res.analysis;
                                    state.findings = res.analysis.findings || [];
                                    state.proposals = res.proposals || [];
                                    state.appliedFixes = res.applied_fixes || [];
                                    state.selectedFinding = null;

                                    renderDashboard();

                                    if (state.activeViewerFile === proposal.file_path) {
                                        openFileInViewer(proposal.file_path, proposal.line_number);
                                    }
                                } catch (err) {
                                    showToast('error', err.message);
                                } finally {
                                    state.isProcessingAction = false;
                                    applyBtn.disabled = false;
                                    if (labelSpan) labelSpan.textContent = 'Review & Apply Safe Fix';
                                }
                            });
                        },
                    },
                });
                actions.appendChild(applyBtn);
            } else {
                const rollbackBtn = el('button', {
                    className: 'btn btn-secondary btn-sm',
                    attrs: { type: 'button', title: `Restore ${matchingApplied.file_path} from verified .bak backup` },
                    children: [svgIcon('undo', 14), el('span', { text: 'Rollback to Backup' })],
                    events: {
                        click: async () => {
                            await executeRollback(matchingApplied, rollbackBtn, 'Rollback to Backup');
                        },
                    },
                });
                actions.appendChild(rollbackBtn);
            }

            if (state.containerAvailable) {
                const verifyBtn = el('button', {
                    className: 'btn btn-secondary btn-sm',
                    attrs: { type: 'button' },
                    children: [svgIcon('shield', 14), el('span', { text: 'Verify in Sandbox' })],
                    events: {
                        click: async () => {
                            if (state.isProcessingAction) return;
                            state.isProcessingAction = true;
                            verifyBtn.disabled = true;
                            const labelSpan = verifyBtn.querySelector('span');
                            if (labelSpan) labelSpan.textContent = 'Verifying in Sandbox...';

                            try {
                                const res = await api.verifyFix(proposal, proposalIndex);
                                showToast('success', 'Fix verification completed in isolated container.');

                                let reportCard = card.querySelector('.verification-report-card');
                                if (!reportCard) {
                                    reportCard = el('div', { className: 'verification-report-card' });
                                    card.appendChild(reportCard);
                                }
                                clearElement(reportCard);

                                const report = res.report || {};
                                const resStatus = report.resolution_status || 'unknown';
                                let badgeClass = 'badge-warning';
                                if (resStatus === 'fully_resolved') badgeClass = 'badge-success';
                                else if (resStatus === 'regression_detected') badgeClass = 'badge-error';

                                reportCard.appendChild(
                                    el('div', {
                                        className: 'verif-header',
                                        children: [
                                            el('span', {
                                                className: 'verif-title-group',
                                                children: [
                                                    svgIcon('flask', 14),
                                                    el('span', { text: 'Sandbox Verification Report' }),
                                                ],
                                            }),
                                            el('span', {
                                                className: `badge ${badgeClass}`,
                                                text: resStatus,
                                            }),
                                        ],
                                    })
                                );
                                reportCard.appendChild(
                                    el('p', {
                                        className: 'verif-summary',
                                        text: report.summary || 'Verification run complete.',
                                    })
                                );
                                if (report.execution_duration_seconds != null) {
                                    reportCard.appendChild(
                                        el('div', {
                                            className: 'verif-meta',
                                            text: `Duration: ${Number(report.execution_duration_seconds).toFixed(2)}s | Timeout: ${report.timed_out ? 'Yes' : 'No'}`,
                                        })
                                    );
                                }
                            } catch (err) {
                                showToast('error', err.message);
                            } finally {
                                state.isProcessingAction = false;
                                verifyBtn.disabled = false;
                                if (labelSpan) labelSpan.textContent = 'Verify in Sandbox';
                            }
                        },
                    },
                });
                actions.appendChild(verifyBtn);
            } else {
                const inactiveNote = el('div', {
                    className: 'sandbox-inactive-note',
                    children: [
                        svgIcon('lock', 12),
                        el('span', { text: 'Sandbox verification disabled (requires Docker/Podman)' }),
                    ],
                });
                actions.appendChild(inactiveNote);
            }

            card.appendChild(actions);
        }

        return card;
    }

    async function openFileInViewer(filePath, highlightLine = null) {
        switchTab('files');
        state.activeViewerFile = filePath;
        renderFileTree();

        const activePathEl = document.getElementById('active-file-path');
        const linesPill = document.getElementById('active-file-lines');
        const copyBtn = document.getElementById('copy-file-btn');
        const statusBadge = document.getElementById('active-file-status');
        const codeViewer = document.getElementById('code-viewer');
        if (!codeViewer) return;

        if (activePathEl) activePathEl.textContent = filePath;
        if (statusBadge) statusBadge.textContent = 'Loading...';
        clearElement(codeViewer);

        codeViewer.appendChild(
            el('div', {
                className: 'skeleton-stack',
                attrs: { style: 'padding: 16px;' },
                children: [
                    el('div', { className: 'skeleton-line w-40' }),
                    el('div', { className: 'skeleton-line w-90' }),
                    el('div', { className: 'skeleton-line w-75' }),
                    el('div', { className: 'skeleton-line w-90' }),
                ],
            })
        );

        try {
            const res = await api.getFileContent(filePath);
            const rawContent = res.content || '';
            state.activeViewerContent = rawContent;
            clearElement(codeViewer);

            const lines = rawContent.split('\n');
            const isPython = filePath.toLowerCase().endsWith('.py');
            const findingLines = new Set(
                state.findings
                    .filter((f) => f.file_name === filePath && f.line_number != null)
                    .map((f) => Number(f.line_number))
            );

            if (linesPill) {
                linesPill.style.display = 'inline-block';
                linesPill.textContent = `${lines.length} lines`;
            }
            if (copyBtn) {
                copyBtn.style.display = 'inline-flex';
            }
            if (statusBadge) {
                const count = findingLines.size;
                statusBadge.textContent = count > 0 ? `${count} finding line${count > 1 ? 's' : ''}` : 'Read-only';
            }

            let targetLineElement = null;

            lines.forEach((lineText, idx) => {
                const lineNum = idx + 1;
                const isHighlight = highlightLine != null && lineNum === Number(highlightLine);
                const hasFinding = findingLines.has(lineNum);

                const codeSpan = el('span', { className: 'line-text' });
                if (isPython) {
                    appendHighlightedPythonLine(codeSpan, lineText);
                } else {
                    codeSpan.textContent = lineText;
                }

                const lineEl = el('div', {
                    className: `code-line ${isHighlight ? 'line-highlight' : ''} ${!isHighlight && hasFinding ? 'line-has-finding' : ''}`,
                    children: [
                        el('span', { className: 'line-number', text: String(lineNum) }),
                        codeSpan,
                    ],
                });

                if (isHighlight) {
                    targetLineElement = lineEl;
                }
                codeViewer.appendChild(lineEl);
            });

            if (targetLineElement) {
                setTimeout(() => {
                    targetLineElement.scrollIntoView({ behavior: 'smooth', block: 'center' });
                }, 90);
            }
        } catch (err) {
            if (statusBadge) statusBadge.textContent = 'Error';
            clearElement(codeViewer);
            codeViewer.appendChild(
                el('div', {
                    attrs: { style: 'padding: 20px; color: var(--accent-red);' },
                    text: `Error loading file: ${err.message}`,
                })
            );
        }
    }

    function renderDependencyGraph() {
        const grid = document.getElementById('dependency-graph-grid');
        const alertBanner = document.getElementById('cycle-alert-banner');
        const cycleList = document.getElementById('cycle-badges-list');
        if (!grid) return;

        clearElement(grid);
        if (cycleList) clearElement(cycleList);

        const analysis = state.projectData?.analysis || {};
        const graph = analysis.import_graph || {};
        const circularImports = analysis.circular_imports || [];

        if (circularImports.length > 0 && alertBanner && cycleList) {
            alertBanner.style.display = 'flex';
            circularImports.forEach((cycle) => {
                const cycleText = Array.isArray(cycle) ? cycle.join(' -> ') : String(cycle);
                cycleList.appendChild(
                    el('div', {
                        className: 'cycle-badge',
                        children: [svgIcon('refresh', 12), el('span', { text: cycleText })],
                    })
                );
            });
        } else if (alertBanner) {
            alertBanner.style.display = 'none';
        }

        const q = (state.graphQuery || '').toLowerCase().trim();
        const files = Object.keys(graph)
            .sort()
            .filter((f) => {
                if (!q) return true;
                const imports = graph[f] || [];
                return f.toLowerCase().includes(q) || imports.some((imp) => imp.toLowerCase().includes(q));
            });

        if (files.length === 0) {
            grid.appendChild(
                el('div', {
                    className: 'empty-detail-placeholder',
                    children: [
                        el('div', { className: 'placeholder-icon', children: [svgIcon('info', 22)] }),
                        el('h3', { text: q ? 'No matching modules' : 'No module graph available' }),
                        el('p', {
                            text: q
                                ? 'No project modules matched your search filter.'
                                : 'No inter-module imports detected in this project.',
                        }),
                    ],
                })
            );
            return;
        }

        files.forEach((file) => {
            const imports = graph[file] || [];
            const hasCycle = circularImports.some(
                (c) => Array.isArray(c) && c.includes(file)
            );

            const titleChildren = [
                svgIcon('file-code', 14),
                el('span', { text: file }),
            ];
            if (hasCycle) {
                titleChildren.push(el('span', { className: 'badge badge-warning', text: 'Cycle' }));
            }

            const card = el('div', {
                className: `dep-card ${hasCycle ? 'dep-has-cycle' : ''}`,
                children: [
                    el('div', {
                        className: 'dep-card-title',
                        children: titleChildren,
                    }),
                ],
            });

            if (imports.length === 0) {
                card.appendChild(
                    el('span', {
                        attrs: { style: 'font-size: 12px; color: var(--text-muted);' },
                        text: 'No local project imports.',
                    })
                );
            } else {
                const list = el('div', { className: 'dep-imports-list' });
                imports.forEach((imp) => {
                    list.appendChild(
                        el('button', {
                            className: 'dep-import-item',
                            attrs: { type: 'button', title: `Open ${imp} in Code Explorer` },
                            children: [
                                el('span', { className: 'dep-arrow', children: [svgIcon('arrowRight', 12)] }),
                                el('span', { text: imp }),
                            ],
                            events: {
                                click: () => {
                                    if (state.extractedFiles.includes(imp)) {
                                        openFileInViewer(imp);
                                    }
                                },
                            },
                        })
                    );
                });
                card.appendChild(list);
            }

            grid.appendChild(card);
        });
    }

    async function renderGlossary(filterText = '') {
        const grid = document.getElementById('glossary-grid');
        if (!grid) return;

        if (Object.keys(state.glossaryData).length === 0) {
            renderPedagogySkeleton(grid);
            try {
                state.glossaryData = await api.getGlossary();
            } catch (err) {
                clearElement(grid);
                grid.appendChild(el('p', { text: 'Unable to load glossary terms.' }));
                return;
            }
        }

        clearElement(grid);
        const q = filterText.toLowerCase().trim();
        const terms = Object.keys(state.glossaryData).sort();

        let matchCount = 0;
        terms.forEach((term) => {
            const def = state.glossaryData[term];
            if (q && !term.toLowerCase().includes(q) && !def.toLowerCase().includes(q)) {
                return;
            }
            matchCount++;
            const card = el('div', {
                className: 'glossary-card',
                children: [
                    el('h4', { text: term }),
                    el('p', { text: def }),
                ],
            });
            grid.appendChild(card);
        });

        if (matchCount === 0) {
            grid.appendChild(
                el('div', {
                    className: 'empty-detail-placeholder',
                    children: [
                        el('div', { className: 'placeholder-icon', children: [svgIcon('book', 22)] }),
                        el('h3', { text: 'No matching terms' }),
                        el('p', { text: 'No glossary concepts match your search query.' }),
                    ],
                })
            );
        }
    }

    function switchTab(tabName) {
        state.activeTab = tabName;

        document.querySelectorAll('.sidebar-nav .nav-item').forEach((btn) => {
            if (btn.getAttribute('data-tab') === tabName) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });

        renderDashboard();

        const views = {
            findings: document.getElementById('view-findings'),
            files: document.getElementById('view-files'),
            graph: document.getElementById('view-graph'),
            glossary: document.getElementById('view-glossary'),
        };

        for (const [name, elView] of Object.entries(views)) {
            if (elView) {
                elView.style.display = name === tabName ? 'block' : 'none';
            }
        }

        if (tabName === 'glossary') {
            const glossarySearch = document.getElementById('glossary-search');
            renderGlossary(glossarySearch ? glossarySearch.value : '');
        }
    }

    // -------------------------------------------------------------------------
    // Mobile Sidebar Drawer Helpers
    // -------------------------------------------------------------------------
    function closeMobileSidebar() {
        const sidebar = document.getElementById('app-sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        const toggle = document.getElementById('mobile-nav-toggle');
        if (sidebar) sidebar.classList.remove('mobile-open');
        if (backdrop) backdrop.classList.remove('visible');
        if (toggle) toggle.setAttribute('aria-expanded', 'false');
    }

    function toggleMobileSidebar() {
        const sidebar = document.getElementById('app-sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        const toggle = document.getElementById('mobile-nav-toggle');
        if (!sidebar) return;

        const isOpen = sidebar.classList.toggle('mobile-open');
        if (backdrop) backdrop.classList.toggle('visible', isOpen);
        if (toggle) toggle.setAttribute('aria-expanded', String(isOpen));
    }

    // -------------------------------------------------------------------------
    // Event Handlers & Initialization
    // -------------------------------------------------------------------------
    function setUploadProgress(percent, detailText) {
        const bar = document.getElementById('upload-progress-bar');
        const detail = document.getElementById('loading-detail');

        if (bar) bar.style.width = `${percent}%`;
        if (detail && detailText) detail.textContent = detailText;
    }

    async function handleFileUpload(file) {
        if (!file) return;

        if (!file.name.toLowerCase().endsWith('.zip')) {
            showToast('error', 'Please select a valid .zip archive.');
            return;
        }

        if (file.size > 10 * 1024 * 1024) {
            showToast('error', 'File size exceeds maximum allowed limit of 10 MB.');
            return;
        }

        const overlay = document.getElementById('loading-overlay');
        if (overlay) overlay.style.display = 'flex';
        setUploadProgress(15, `Uploading ${file.name}...`);

        try {
            const data = await api.uploadArchive(file, (pct, msg) => {
                setUploadProgress(pct, msg);
            });
            setUploadProgress(100, 'Analysis complete.');

            if (state.sessionId) {
                api.deleteSession().catch(() => {});
            }
            clearProjectSessionState();

            state.sessionId = data.session_id;
            state.csrfToken = data.csrf_token;
            state.projectName = file.name;
            state.projectData = data;
            state.extractedFiles = data.extracted_files || [];
            state.findings = data.analysis?.findings || [];
            state.proposals = data.proposals || [];
            state.appliedFixes = data.applied_fixes || [];

            switchTab('findings');
            showToast('success', `Analyzed ${file.name} (${state.extractedFiles.length} files scanned).`);
        } catch (err) {
            showToast('error', err.message);
        } finally {
            if (overlay) overlay.style.display = 'none';
        }
    }

    function attachEventListeners() {
        // Mobile Navigation Drawer
        const mobileToggle = document.getElementById('mobile-nav-toggle');
        const backdrop = document.getElementById('sidebar-backdrop');
        if (mobileToggle) mobileToggle.addEventListener('click', toggleMobileSidebar);
        if (backdrop) backdrop.addEventListener('click', closeMobileSidebar);

        // File Input Upload
        const fileInput = document.getElementById('zip-file-input');
        if (fileInput) {
            fileInput.addEventListener('change', (e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
                fileInput.value = '';
            });
        }

        // Keyboard activation for label#upload-btn
        const uploadBtn = document.getElementById('upload-btn');
        if (uploadBtn && fileInput) {
            uploadBtn.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInput.click();
                }
            });
        }

        // Dropzone browse button (CSP-safe event binding, no inline onclick)
        const browseBtn = document.getElementById('dropzone-browse-btn');
        if (browseBtn && fileInput) {
            browseBtn.addEventListener('click', () => {
                fileInput.click();
            });
        }

        // Drag and Drop
        const dropzone = document.getElementById('upload-dropzone');
        if (dropzone) {
            ['dragenter', 'dragover'].forEach((eventName) => {
                dropzone.addEventListener(eventName, (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    dropzone.classList.add('drag-active');
                });
            });

            ['dragleave', 'drop'].forEach((eventName) => {
                dropzone.addEventListener(eventName, (e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    dropzone.classList.remove('drag-active');
                });
            });

            dropzone.addEventListener('drop', (e) => {
                const file = e.dataTransfer?.files?.[0];
                if (file) handleFileUpload(file);
            });
        }

        // Interactive Stat Cards
        const statFiles = document.getElementById('stat-files');
        const statErrors = document.getElementById('stat-errors');
        const statWarnings = document.getElementById('stat-warnings');
        const statSecrets = document.getElementById('stat-secrets');
        const statCycles = document.getElementById('stat-cycles');

        if (statFiles) {
            statFiles.addEventListener('click', () => {
                if (state.activeViewerFile) switchTab('files');
                else if (state.extractedFiles.length > 0) openFileInViewer(state.extractedFiles[0]);
            });
        }
        if (statErrors) {
            statErrors.addEventListener('click', () => {
                switchTab('findings');
                state.filterSeverity = 'error';
                const sevSelect = document.getElementById('filter-severity');
                if (sevSelect) sevSelect.value = 'error';
                renderFilteredFindings();
            });
        }
        if (statWarnings) {
            statWarnings.addEventListener('click', () => {
                switchTab('findings');
                state.filterSeverity = 'warning';
                const sevSelect = document.getElementById('filter-severity');
                if (sevSelect) sevSelect.value = 'warning';
                renderFilteredFindings();
            });
        }
        if (statSecrets) {
            statSecrets.addEventListener('click', () => {
                const banner = document.getElementById('secret-alert-banner');
                if (banner && banner.style.display !== 'none') {
                    banner.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                } else {
                    showToast('info', 'No exposed secrets detected in this project.');
                }
            });
        }
        if (statCycles) {
            statCycles.addEventListener('click', () => switchTab('graph'));
        }

        // Copy Active File Button
        const copyFileBtn = document.getElementById('copy-file-btn');
        if (copyFileBtn) {
            copyFileBtn.addEventListener('click', async () => {
                if (!state.activeViewerContent) return;
                try {
                    await navigator.clipboard.writeText(state.activeViewerContent);
                    showToast('success', `Copied ${state.activeViewerFile} to clipboard.`);
                } catch (err) {
                    showToast('warning', 'Clipboard access unavailable in this context.');
                }
            });
        }

        // Close / Reset Session
        const resetBtn = document.getElementById('reset-session-btn');
        if (resetBtn) {
            resetBtn.addEventListener('click', async () => {
                await api.deleteSession();
                clearProjectSessionState();
                switchTab('findings');
                showToast('info', 'Project session closed.');
            });
        }

        // Modal close buttons & Escape handling
        const confirmClose = document.getElementById('confirm-modal-close');
        const confirmCancel = document.getElementById('confirm-modal-cancel');
        if (confirmClose) confirmClose.addEventListener('click', hideConfirmFixModal);
        if (confirmCancel) confirmCancel.addEventListener('click', hideConfirmFixModal);

        const glossaryClose = document.getElementById('glossary-modal-close');
        const glossaryDismiss = document.getElementById('glossary-modal-dismiss');
        if (glossaryClose) glossaryClose.addEventListener('click', hideGlossaryModal);
        if (glossaryDismiss) glossaryDismiss.addEventListener('click', hideGlossaryModal);

        window.addEventListener('click', (e) => {
            const confirmModal = document.getElementById('confirm-modal');
            const glossaryModal = document.getElementById('glossary-modal');
            if (confirmModal && e.target === confirmModal) hideConfirmFixModal();
            if (glossaryModal && e.target === glossaryModal) hideGlossaryModal();
        });

        window.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                hideConfirmFixModal();
                hideGlossaryModal();
                closeMobileSidebar();
            }
        });

        // Navigation Tabs
        document.querySelectorAll('.sidebar-nav .nav-item').forEach((btn) => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-tab');
                closeMobileSidebar();
                if (tab) switchTab(tab);
            });
        });

        // Search and Filters
        const searchInput = document.getElementById('filter-search');
        if (searchInput) {
            searchInput.addEventListener('input', (e) => {
                state.searchQuery = e.target.value;
                renderFilteredFindings();
            });
        }

        const searchClear = document.getElementById('filter-search-clear');
        if (searchClear && searchInput) {
            searchClear.addEventListener('click', () => {
                searchInput.value = '';
                state.searchQuery = '';
                renderFilteredFindings();
                searchInput.focus();
            });
        }

        const resetFiltersBtn = document.getElementById('btn-reset-filters');
        if (resetFiltersBtn) {
            resetFiltersBtn.addEventListener('click', resetAllFilters);
        }

        const sevSelect = document.getElementById('filter-severity');
        if (sevSelect) {
            sevSelect.addEventListener('change', (e) => {
                state.filterSeverity = e.target.value;
                renderFilteredFindings();
            });
        }

        const ruleSelect = document.getElementById('filter-rule');
        if (ruleSelect) {
            ruleSelect.addEventListener('change', (e) => {
                state.filterRule = e.target.value;
                renderFilteredFindings();
            });
        }

        const fileSelect = document.getElementById('filter-file');
        if (fileSelect) {
            fileSelect.addEventListener('change', (e) => {
                state.filterFile = e.target.value;
                renderFilteredFindings();
            });
        }

        const graphSearch = document.getElementById('graph-search');
        if (graphSearch) {
            graphSearch.addEventListener('input', (e) => {
                state.graphQuery = e.target.value;
                renderDependencyGraph();
            });
        }

        const glossarySearch = document.getElementById('glossary-search');
        if (glossarySearch) {
            glossarySearch.addEventListener('input', (e) => {
                renderGlossary(e.target.value);
            });
        }
    }

    // -------------------------------------------------------------------------
    // App Bootstrap
    // -------------------------------------------------------------------------
    async function refreshServerStatus() {
        const status = await api.getSystemStatus();
        updateServerStatus(status);
        return status;
    }

    async function init() {
        attachEventListeners();
        renderDashboard();

        await refreshServerStatus();

        if (window.location.protocol !== 'file:') {
            setInterval(() => {
                refreshServerStatus();
            }, 15000);
        }

        api.getGlossary()
            .then((data) => {
                state.glossaryData = data || {};
            })
            .catch(() => {});
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
