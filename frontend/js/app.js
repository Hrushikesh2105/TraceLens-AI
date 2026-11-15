/**
 * TraceLens AI - Frontend Dashboard Application (Stage 6, Phase 6.3).
 *
 * Implements client-side logic for the Intelligent Debugging Assistant:
 * - Real-time connection to Phase 6.1 backend API endpoints.
 * - Project archive upload with drag-and-drop support.
 * - Dynamic filtering of static findings by severity, rule, and file.
 * - Protected file inspection with line-level defect highlighting.
 * - Multi-level pedagogical explanations (Beginner, Intermediate, Advanced) across all 6 sections:
 *   What it means, Why it happens, Program impact, Safe example, How to prevent it, Key takeaway.
 * - Interactive glossary access with clickable concept chips and searchable terms.
 * - Smart fix preview cards with side-by-side comparisons, unified diffs, and manual-review alerts.
 * - Explicit user confirmation modal before fix application.
 * - Safe rollback support from verified backup copies.
 * - Concurrency protection preventing duplicate or overlapping in-flight actions.
 * - Defense-in-depth XSS protection: strictly avoids unsafe innerHTML for untrusted content.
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
        selectedFinding: null,
        activeTab: 'findings',
        pedagogyLevel: 'beginner',
        glossaryData: {},
        filterSeverity: 'all',
        filterRule: 'all',
        filterFile: 'all',
        searchQuery: '',
        isProcessingAction: false,
        activeViewerFile: null,
        containerAvailable: false,
    };

    // Mapping of rules to relevant core Python concepts for quick glossary exploration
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
    // Safe DOM Creation Utilities (Zero-XSS Guarantee)
    // -------------------------------------------------------------------------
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
    // Toast Notifications
    // -------------------------------------------------------------------------
    function showToast(type, message) {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const icon = type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️';
        const toast = el('div', {
            className: `toast toast-${type}`,
            children: [
                el('span', { text: icon }),
                el('span', { text: message }),
            ],
        });

        container.appendChild(toast);
        setTimeout(() => {
            if (toast.parentNode) {
                toast.parentNode.removeChild(toast);
            }
        }, 4500);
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

        fileEl.textContent = `${proposal.file_path} (Line ${proposal.line_number || 'N/A'}) - Rule: ${proposal.rule_id}`;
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
            const previewLines = proposal.diff.split('\n').slice(0, 8);
            previewLines.forEach((l) => {
                let cls = 'diff-line';
                if (l.startsWith('+')) cls += ' diff-add';
                else if (l.startsWith('-')) cls += ' diff-del';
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
            try {
                const res = await fetch('/api/system/status');
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                return await res.json();
            } catch (err) {
                return { success: false, error: err.message };
            }
        },

        async uploadArchive(file) {
            const formData = new FormData();
            formData.append('file', file, file.name);

            const res = await fetch('/api/upload', {
                method: 'POST',
                body: formData,
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || `Upload failed with HTTP ${res.status}`);
            }
            return data;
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

        async applyFix(proposalIndex) {
            if (!state.sessionId || !state.csrfToken) {
                throw new Error('Active session and CSRF token required');
            }

            const res = await fetch(`/api/project/${state.sessionId}/fix/apply`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': state.csrfToken,
                },
                body: JSON.stringify({
                    proposal_index: proposalIndex,
                    confirm: true,
                }),
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to apply fix');
            }
            return data;
        },

        async rollbackFix(proposalIndex) {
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
                    proposal_index: proposalIndex,
                }),
            });

            const data = await res.json();
            if (!res.ok || !data.success) {
                throw new Error(data.error || 'Failed to rollback fix');
            }
            return data;
        },

        async verifyFix(proposalIndex) {
            if (!state.sessionId || !state.csrfToken) {
                throw new Error('Active session and CSRF token required');
            }

            const res = await fetch(`/api/project/${state.sessionId}/fix/verify`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': state.csrfToken,
                },
                body: JSON.stringify({
                    proposal_index: proposalIndex,
                }),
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
        const dot = document.getElementById('status-dot');
        const text = document.getElementById('status-text');
        if (!dot || !text) return;

        state.containerAvailable = statusData.container_isolation_available === true;

        if (statusData.success && statusData.status === 'online') {
            dot.className = 'status-dot status-online';
            if (state.containerAvailable) {
                text.textContent = `Server Online (Container: ${statusData.container_runtime || 'Active'})`;
            } else {
                text.textContent = 'Server Online (Local Mode)';
            }
        } else {
            dot.className = 'status-dot status-offline';
            text.textContent = 'Server Offline';
        }
    }

    function renderDashboard() {
        const welcome = document.getElementById('welcome-panel');
        const dashboard = document.getElementById('dashboard-container');
        const projectIndicator = document.getElementById('project-indicator');
        const projectNameEl = document.getElementById('project-name');
        const resetBtn = document.getElementById('reset-session-btn');
        const sidebarFiles = document.getElementById('sidebar-file-section');

        if (!state.sessionId) {
            if (welcome) welcome.style.display = 'flex';
            if (dashboard) dashboard.style.display = 'none';
            if (projectIndicator) projectIndicator.style.display = 'none';
            if (resetBtn) resetBtn.style.display = 'none';
            if (sidebarFiles) sidebarFiles.style.display = 'none';
            return;
        }

        if (welcome) welcome.style.display = 'none';
        if (dashboard) dashboard.style.display = 'flex';
        if (projectIndicator) projectIndicator.style.display = 'flex';
        if (resetBtn) resetBtn.style.display = 'inline-flex';
        if (sidebarFiles) sidebarFiles.style.display = 'block';

        if (projectNameEl) {
            projectNameEl.textContent = state.projectName || 'Uploaded Project';
        }

        renderStatistics();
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

    function renderFileTree() {
        const container = document.getElementById('sidebar-file-tree');
        const countBadge = document.getElementById('sidebar-file-count');
        if (!container) return;

        clearElement(container);
        if (countBadge) countBadge.textContent = String(state.extractedFiles.length);

        state.extractedFiles.forEach((filePath) => {
            const item = el('div', {
                className: 'file-tree-item',
                children: [
                    el('span', { text: filePath.endsWith('.py') ? '🐍' : '📄' }),
                    el('span', { text: filePath }),
                ],
                events: {
                    click: () => {
                        document.querySelectorAll('.file-tree-item').forEach((n) => n.classList.remove('active'));
                        item.classList.add('active');
                        openFileInViewer(filePath);
                    },
                },
            });
            container.appendChild(item);
        });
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
        }

        if (fileSelect) {
            const currentFile = fileSelect.value;
            clearElement(fileSelect);
            fileSelect.appendChild(el('option', { attrs: { value: 'all' }, text: 'All Files' }));

            state.extractedFiles.forEach((fp) => {
                fileSelect.appendChild(el('option', { attrs: { value: fp }, text: fp }));
            });
            fileSelect.value = state.extractedFiles.includes(currentFile) ? currentFile : 'all';
        }
    }

    function renderFilteredFindings() {
        const listContainer = document.getElementById('findings-list');
        const countText = document.getElementById('filtered-count-text');
        if (!listContainer) return;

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
            listContainer.appendChild(
                el('div', {
                    className: 'empty-detail-placeholder',
                    children: [
                        el('span', { className: 'placeholder-icon', text: '🎉' }),
                        el('p', { text: 'No code findings match the selected filters.' }),
                    ],
                })
            );
            return;
        }

        filtered.forEach((finding) => {
            const isSelected =
                state.selectedFinding &&
                state.selectedFinding.file_name === finding.file_name &&
                state.selectedFinding.rule_id === finding.rule_id &&
                state.selectedFinding.line_number === finding.line_number;

            const item = el('div', {
                className: `finding-item ${isSelected ? 'active' : ''}`,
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
                    finding.code_evidence
                        ? el('div', { className: 'finding-snippet', text: finding.code_evidence })
                        : el('div', { className: 'finding-snippet', text: finding.explanation || 'Potential code defect' }),
                ],
                events: {
                    click: () => {
                        document.querySelectorAll('.finding-item').forEach((n) => n.classList.remove('active'));
                        item.classList.add('active');
                        state.selectedFinding = finding;
                        renderFindingDetail(finding);
                    },
                },
            });
            listContainer.appendChild(item);
        });

        // Auto-select first finding if none selected or previous selection no longer present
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
            if (firstChild) firstChild.classList.add('active');
        }
    }

    async function renderFindingDetail(finding) {
        const placeholder = document.getElementById('empty-detail-placeholder');
        const detailCard = document.getElementById('finding-detail-card');
        if (!detailCard) return;

        if (!finding) {
            if (placeholder) placeholder.style.display = 'flex';
            detailCard.style.display = 'none';
            return;
        }

        if (placeholder) placeholder.style.display = 'none';
        detailCard.style.display = 'block';
        clearElement(detailCard);

        // Header Section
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
                el('a', {
                    className: 'detail-file-link',
                    text: `📂 ${finding.file_name}:${finding.line_number || 1}`,
                    events: {
                        click: (e) => {
                            e.preventDefault();
                            openFileInViewer(finding.file_name, finding.line_number);
                        },
                    },
                }),
            ],
        });

        // Code Evidence Box
        const evidenceBox = el('div', {
            className: 'evidence-box',
            children: [
                el('div', {
                    className: 'evidence-header',
                    text: `SOURCE EVIDENCE: ${finding.file_name} (Line ${finding.line_number || 'N/A'})`,
                }),
                el('div', {
                    className: 'evidence-content',
                    text: finding.code_evidence || finding.explanation || 'No direct code snippet available.',
                }),
            ],
        });

        // Pedagogy Tabs Container
        const pedagogyContainer = el('div', { className: 'pedagogy-container' });
        const tabsBar = el('div', { className: 'pedagogy-tabs' });
        const contentArea = el('div', { className: 'pedagogy-content' });

        const levels = [
            { id: 'beginner', label: '🌱 Beginner' },
            { id: 'intermediate', label: '🛠️ Intermediate' },
            { id: 'advanced', label: '⚙️ Advanced' },
        ];

        levels.forEach((lvl) => {
            const tabBtn = el('button', {
                className: `pedagogy-tab ${state.pedagogyLevel === lvl.id ? 'active' : ''}`,
                text: lvl.label,
                events: {
                    click: () => {
                        tabsBar.querySelectorAll('.pedagogy-tab').forEach((t) => t.classList.remove('active'));
                        tabBtn.classList.add('active');
                        // Update pedagogy level while strictly preserving state.selectedFinding
                        state.pedagogyLevel = lvl.id;
                        loadPedagogyExplanation(finding.rule_id, lvl.id, contentArea);
                    },
                },
            });
            tabsBar.appendChild(tabBtn);
        });

        pedagogyContainer.appendChild(tabsBar);
        pedagogyContainer.appendChild(contentArea);

        // Append components to detailCard
        detailCard.appendChild(header);
        detailCard.appendChild(evidenceBox);
        detailCard.appendChild(pedagogyContainer);

        // Load pedagogy content asynchronously
        loadPedagogyExplanation(finding.rule_id, state.pedagogyLevel, contentArea);

        // Check for matching fix proposal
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

    async function loadPedagogyExplanation(ruleId, level, container) {
        clearElement(container);
        container.appendChild(el('div', { className: 'spinner', style: 'margin: 16px auto;' }));

        try {
            const exp = await api.getPedagogy(ruleId, level);
            clearElement(container);

            // 1. What it means
            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'WHAT THIS MEANS' }),
                        el('p', { text: exp.what_it_means }),
                    ],
                })
            );

            // 2. Why it happens
            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'WHY IT HAPPENS' }),
                        el('p', { text: exp.why_it_happens }),
                    ],
                })
            );

            // 3. Program impact
            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'PROGRAM IMPACT' }),
                        el('p', { text: exp.how_it_affects_program }),
                    ],
                })
            );

            // 4. Safe corrected example
            if (exp.safe_example) {
                container.appendChild(
                    el('div', {
                        className: 'ped-section',
                        children: [
                            el('h4', { text: 'SAFE CORRECTED EXAMPLE' }),
                            el('div', { className: 'ped-code', text: exp.safe_example }),
                        ],
                    })
                );
            }

            // 5. How to prevent it
            container.appendChild(
                el('div', {
                    className: 'ped-section',
                    children: [
                        el('h4', { text: 'HOW TO PREVENT IT' }),
                        el('p', { text: exp.how_to_prevent }),
                    ],
                })
            );

            // 6. Learning takeaway
            container.appendChild(
                el('div', {
                    className: 'ped-takeaway',
                    children: [
                        el('h4', { text: '💡 KEY TAKEAWAY' }),
                        el('p', { text: exp.learning_takeaway }),
                    ],
                })
            );

            // Related Python Concepts Quick-Links
            const relatedConcepts = RULE_CONCEPTS_MAP[ruleId] || [];
            if (relatedConcepts.length > 0) {
                const chipsContainer = el('div', { className: 'concept-chips-container' });
                chipsContainer.appendChild(el('span', { className: 'concept-chips-label', text: 'Related Concepts: ' }));
                relatedConcepts.forEach((concept) => {
                    chipsContainer.appendChild(
                        el('button', {
                            className: 'concept-chip',
                            text: `📖 ${concept}`,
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
                        el('h4', { text: 'EXPLANATION' }),
                        el('p', { text: 'Explanation details could not be loaded.' }),
                    ],
                })
            );
        }
    }

    function renderFixProposalCard(proposal, proposalIndex) {
        const card = el('div', { className: 'fix-preview-card' });

        const header = el('div', {
            className: 'fix-preview-header',
            children: [
                el('h4', { text: '🔧 Smart Fix Experience' }),
                proposal.can_auto_fix
                    ? el('span', { className: 'badge badge-info', text: 'Automated Fix Available' })
                    : el('span', { className: 'badge badge-warning', text: 'Manual Review Required' }),
            ],
        });
        card.appendChild(header);

        // Side-by-side Before & After comparison for automated fixes
        if (proposal.can_auto_fix && proposal.original_code && proposal.suggested_code) {
            const sbs = el('div', { className: 'side-by-side-diff' });
            const origCol = el('div', {
                className: 'diff-column diff-original',
                children: [
                    el('div', { className: 'diff-col-header', text: 'Original Code (Before)' }),
                    el('pre', { className: 'diff-code-content', text: proposal.original_code }),
                ],
            });
            const propCol = el('div', {
                className: 'diff-column diff-proposed',
                children: [
                    el('div', { className: 'diff-col-header', text: 'Proposed Fix (After)' }),
                    el('pre', { className: 'diff-code-content', text: proposal.suggested_code }),
                ],
            });
            sbs.appendChild(origCol);
            sbs.appendChild(propCol);
            card.appendChild(sbs);
        }

        // Unified Diff View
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

        // Explanation of why the change is appropriate
        if (proposal.reason) {
            card.appendChild(
                el('p', {
                    className: 'fix-reason',
                    children: [
                        el('strong', { text: 'Why this change is appropriate: ' }),
                        document.createTextNode(proposal.reason),
                    ],
                })
            );
        }

        // Potential risks or limitations
        if (proposal.risks) {
            card.appendChild(
                el('p', {
                    className: 'fix-risks',
                    children: [
                        el('strong', { text: 'Potential Risks & Considerations: ' }),
                        document.createTextNode(proposal.risks),
                    ],
                })
            );
        }

        // Manual Review Guidance Card when automatic fix is unsafe
        if (!proposal.can_auto_fix) {
            const manualCard = el('div', {
                className: 'manual-review-card',
                children: [
                    el('div', {
                        className: 'manual-review-title',
                        children: [
                            el('span', { text: '⚠️' }),
                            el('span', { text: 'Manual Review Required for Safe Resolution' }),
                        ],
                    }),
                    el('div', {
                        className: 'manual-review-body',
                        children: [
                            el('p', {
                                text: proposal.manual_review_note ||
                                      'This defect cannot be resolved automatically without potentially altering your program logic.',
                            }),
                        ],
                    }),
                ],
            });
            card.appendChild(manualCard);
        }

        // Action Buttons for Automated Fixes
        if (proposal.can_auto_fix) {
            const actions = el('div', { className: 'fix-actions', style: 'margin-top: 14px;' });

            const applyBtn = el('button', {
                className: 'btn btn-primary',
                text: 'Review & Apply Safe Fix',
                events: {
                    click: () => {
                        if (state.isProcessingAction) return;

                        // Open explicit confirmation modal before applying
                        showConfirmFixModal(proposal, async () => {
                            if (state.isProcessingAction) return;
                            state.isProcessingAction = true;
                            applyBtn.disabled = true;
                            applyBtn.textContent = 'Applying...';

                            try {
                                const res = await api.applyFix(proposalIndex);
                                showToast('success', `Fix applied to ${proposal.file_path}! Project re-analyzed.`);

                                // Update state with refreshed analysis
                                state.projectData.analysis = res.analysis;
                                state.findings = res.analysis.findings || [];
                                state.proposals = res.proposals || [];

                                // Re-render dashboard
                                renderDashboard();

                                // If code viewer is currently open on this file, refresh its content
                                if (state.activeViewerFile === proposal.file_path) {
                                    openFileInViewer(proposal.file_path, proposal.line_number);
                                }
                            } catch (err) {
                                showToast('error', err.message);
                            } finally {
                                state.isProcessingAction = false;
                                applyBtn.disabled = false;
                                applyBtn.textContent = 'Review & Apply Safe Fix';
                            }
                        });
                    },
                },
            });

            const rollbackBtn = el('button', {
                className: 'btn btn-secondary',
                text: 'Rollback to Backup',
                events: {
                    click: async () => {
                        if (state.isProcessingAction) return;
                        state.isProcessingAction = true;
                        rollbackBtn.disabled = true;
                        rollbackBtn.textContent = 'Rolling back...';

                        try {
                            const res = await api.rollbackFix(proposalIndex);
                            showToast('success', `Rolled back ${proposal.file_path} from verified backup.`);

                            state.projectData.analysis = res.analysis;
                            state.findings = res.analysis.findings || [];
                            state.proposals = res.proposals || [];

                            renderDashboard();

                            if (state.activeViewerFile === proposal.file_path) {
                                openFileInViewer(proposal.file_path, proposal.line_number);
                            }
                        } catch (err) {
                            showToast('error', err.message);
                        } finally {
                            state.isProcessingAction = false;
                            rollbackBtn.disabled = false;
                            rollbackBtn.textContent = 'Rollback to Backup';
                        }
                    },
                },
            });

            actions.appendChild(applyBtn);
            actions.appendChild(rollbackBtn);

            if (state.containerAvailable) {
                const verifyBtn = el('button', {
                    className: 'btn btn-secondary',
                    text: '🛡️ Verify in Sandbox',
                    events: {
                        click: async () => {
                            if (state.isProcessingAction) return;
                            state.isProcessingAction = true;
                            verifyBtn.disabled = true;
                            verifyBtn.textContent = 'Verifying in Sandbox...';

                            try {
                                const res = await api.verifyFix(proposalIndex);
                                showToast('success', 'Fix verification completed in container!');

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
                                            el('span', { text: '🧪 Sandbox Verification Report' }),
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
                                verifyBtn.textContent = '🛡️ Verify in Sandbox';
                            }
                        },
                    },
                });
                actions.appendChild(verifyBtn);
            } else {
                const inactiveNote = el('div', {
                    className: 'sandbox-inactive-note',
                    children: [
                        el('span', { text: '🔒' }),
                        el('span', { text: 'Sandbox verification disabled (requires Docker/Podman container runtime)' }),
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

        const activePathEl = document.getElementById('active-file-path');
        const codeViewer = document.getElementById('code-viewer');
        if (!codeViewer) return;

        if (activePathEl) activePathEl.textContent = filePath;
        clearElement(codeViewer);

        const loadingIndicator = el('div', { className: 'spinner', style: 'margin: 20px auto;' });
        codeViewer.appendChild(loadingIndicator);

        try {
            const res = await api.getFileContent(filePath);
            clearElement(codeViewer);

            const lines = (res.content || '').split('\n');
            let targetLineElement = null;

            lines.forEach((lineText, idx) => {
                const lineNum = idx + 1;
                const isHighlight = highlightLine != null && lineNum === Number(highlightLine);

                const lineEl = el('div', {
                    className: `code-line ${isHighlight ? 'line-highlight' : ''}`,
                    children: [
                        el('span', { className: 'line-number', text: String(lineNum) }),
                        el('span', { className: 'line-text', text: lineText }),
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
                }, 100);
            }
        } catch (err) {
            clearElement(codeViewer);
            codeViewer.appendChild(
                el('div', {
                    style: 'padding: 20px; color: var(--accent-red);',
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

        // Check for cycles
        if (circularImports.length > 0 && alertBanner && cycleList) {
            alertBanner.style.display = 'flex';
            circularImports.forEach((cycle) => {
                const cycleText = Array.isArray(cycle) ? cycle.join(' ➔ ') : String(cycle);
                cycleList.appendChild(
                    el('div', { className: 'cycle-badge', text: `🔄 ${cycleText}` })
                );
            });
        } else if (alertBanner) {
            alertBanner.style.display = 'none';
        }

        const files = Object.keys(graph).sort();
        if (files.length === 0) {
            grid.appendChild(
                el('div', {
                    className: 'empty-detail-placeholder',
                    children: [
                        el('p', { text: 'No inter-module imports detected in this project.' }),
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

            const card = el('div', {
                className: `dep-card ${hasCycle ? 'dep-has-cycle' : ''}`,
                children: [
                    el('div', {
                        className: 'dep-card-title',
                        children: [
                            el('span', { text: '📄' }),
                            el('span', { text: file }),
                            hasCycle
                                ? el('span', { className: 'badge badge-warning', text: 'CYCLE' })
                                : null,
                        ],
                    }),
                ],
            });

            if (imports.length === 0) {
                card.appendChild(
                    el('span', {
                        style: 'font-size: 11px; color: var(--text-muted); font-style: italic;',
                        text: 'No local dependencies imported.',
                    })
                );
            } else {
                const list = el('div', { className: 'dep-imports-list' });
                imports.forEach((imp) => {
                    list.appendChild(
                        el('div', {
                            className: 'dep-import-item',
                            children: [
                                el('span', { className: 'dep-arrow', text: '↳' }),
                                el('span', { text: imp }),
                            ],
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
            clearElement(grid);
            grid.appendChild(el('div', { className: 'spinner', style: 'margin: 20px auto;' }));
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
                    children: [el('p', { text: 'No glossary concepts match your search.' })],
                })
            );
        }
    }

    function switchTab(tabName) {
        state.activeTab = tabName;

        // Update sidebar nav buttons
        document.querySelectorAll('.sidebar-nav .nav-item').forEach((btn) => {
            if (btn.getAttribute('data-tab') === tabName) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });

        // Hide all views, display requested view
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
            renderGlossary();
        }
    }

    // -------------------------------------------------------------------------
    // Event Handlers & Initialization
    // -------------------------------------------------------------------------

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

        try {
            const data = await api.uploadArchive(file);
            state.sessionId = data.session_id;
            state.csrfToken = data.csrf_token;
            state.projectName = file.name;
            state.projectData = data;
            state.extractedFiles = data.extracted_files || [];
            state.findings = data.analysis?.findings || [];
            state.proposals = data.proposals || [];
            state.selectedFinding = null;

            renderDashboard();
            switchTab('findings');
            showToast('success', `Analyzed ${file.name} successfully!`);
        } catch (err) {
            showToast('error', err.message);
        } finally {
            if (overlay) overlay.style.display = 'none';
        }
    }

    function attachEventListeners() {
        // File Input Upload
        const fileInput = document.getElementById('zip-file-input');
        if (fileInput) {
            fileInput.addEventListener('change', (e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
                fileInput.value = '';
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

        // Close / Reset Session
        const resetBtn = document.getElementById('reset-session-btn');
        if (resetBtn) {
            resetBtn.addEventListener('click', async () => {
                await api.deleteSession();
                state.sessionId = null;
                state.csrfToken = null;
                state.projectData = null;
                state.extractedFiles = [];
                state.findings = [];
                state.proposals = [];
                state.selectedFinding = null;
                renderDashboard();
                showToast('info', 'Project session closed.');
            });
        }

        // Modal close buttons
        const confirmClose = document.getElementById('confirm-modal-close');
        const confirmCancel = document.getElementById('confirm-modal-cancel');
        if (confirmClose) confirmClose.addEventListener('click', hideConfirmFixModal);
        if (confirmCancel) confirmCancel.addEventListener('click', hideConfirmFixModal);

        const glossaryClose = document.getElementById('glossary-modal-close');
        const glossaryDismiss = document.getElementById('glossary-modal-dismiss');
        if (glossaryClose) glossaryClose.addEventListener('click', hideGlossaryModal);
        if (glossaryDismiss) glossaryDismiss.addEventListener('click', hideGlossaryModal);

        // Click outside modal to close
        window.addEventListener('click', (e) => {
            const confirmModal = document.getElementById('confirm-modal');
            const glossaryModal = document.getElementById('glossary-modal');
            if (confirmModal && e.target === confirmModal) hideConfirmFixModal();
            if (glossaryModal && e.target === glossaryModal) hideGlossaryModal();
        });

        // Navigation Tabs
        document.querySelectorAll('.sidebar-nav .nav-item').forEach((btn) => {
            btn.addEventListener('click', () => {
                const tab = btn.getAttribute('data-tab');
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
    async function init() {
        attachEventListeners();
        renderDashboard();

        // Check backend server status
        const status = await api.getSystemStatus();
        updateServerStatus(status);

        // Preload glossary in background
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
