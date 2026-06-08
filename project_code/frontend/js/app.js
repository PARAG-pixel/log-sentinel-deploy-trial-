/**
 * SentinelAI Main Application Controller.
 * Manages view states, events, file processing, and WebSocket real-time connections.
 * @namespace SentinelApp
 */
(function() {
  'use strict';

  // Global app state
  const state = {
    currentTab: 'upload',
    ws: null,
    wsReconnectAttempts: 0,
    wsMaxReconnectAttempts: 5,
    wsUrl: `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/live`,
    currentThreshold: 50000,
    restrictedResources: ['server-prod-01', 'server-prod-02', 'database-core', 'vault-secrets', 'admin-panel'],
    adminsList: []
  };

  /**
   * Initializes tab navigation events.
   */
  function initTabs() {
    const tabs = document.querySelectorAll('.nav-tab');
    tabs.forEach(tab => {
      tab.addEventListener('click', (e) => {
        const selectedTab = e.target;
        const targetSectionId = selectedTab.getAttribute('aria-controls');
        
        // Deactivate active tabs
        document.querySelectorAll('.nav-tab').forEach(t => {
          t.classList.remove('active');
          t.setAttribute('aria-selected', 'false');
          t.setAttribute('tabindex', '-1');
        });

        // Hide all sections
        document.querySelectorAll('main > section').forEach(sec => {
          sec.setAttribute('hidden', '');
        });

        // Activate target
        selectedTab.classList.add('active');
        selectedTab.setAttribute('aria-selected', 'true');
        selectedTab.setAttribute('tabindex', '0');
        
        const targetSec = document.getElementById(targetSectionId);
        if (targetSec) {
          targetSec.removeAttribute('hidden');
        }

        // Cache view name
        state.currentTab = targetSectionId.replace('section-', '');
      });

      // Keyboard arrow key navigation support
      tab.addEventListener('keydown', (e) => {
        const tabsArr = Array.from(tabs);
        const currentIndex = tabsArr.indexOf(document.activeElement);
        let nextIndex;

        if (e.key === 'ArrowRight') {
          nextIndex = (currentIndex + 1) % tabsArr.length;
        } else if (e.key === 'ArrowLeft') {
          nextIndex = (currentIndex - 1 + tabsArr.length) % tabsArr.length;
        } else {
          return;
        }

        tabsArr[nextIndex].focus();
        tabsArr[nextIndex].click();
      });
    });
  }

  /**
   * Initializes drag and drop file upload zone.
   */
  /**
   * Initializes drag and drop file upload zone.
   */
  function initUploadZone() {
    const zones = [
      {
        dropZone: document.getElementById('drop-zone'),
        fileInput: document.getElementById('file-input'),
        status: document.getElementById('upload-status'),
        fileName: document.getElementById('upload-file-name'),
        percentage: document.getElementById('upload-percentage'),
        progress: document.getElementById('upload-progress-bar'),
        isDashboard: false
      },
      {
        dropZone: document.getElementById('dashboard-drop-zone'),
        fileInput: document.getElementById('dashboard-file-input'),
        status: document.getElementById('dashboard-upload-status'),
        fileName: document.getElementById('dashboard-upload-file-name'),
        percentage: document.getElementById('dashboard-upload-percentage'),
        progress: document.getElementById('dashboard-upload-progress-bar'),
        isDashboard: true
      }
    ];

    zones.forEach(cfg => {
      const { dropZone, fileInput } = cfg;
      if (!dropZone || !fileInput) return;

      // Open file selector when clicking the drop zone
      dropZone.addEventListener('click', () => fileInput.click());

      // Enable dragover style
      dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
      });

      dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
      });

      dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        
        const files = e.dataTransfer.files;
        if (files.length > 0) {
          handleLogFile(files[0], cfg);
        }
      });

      fileInput.addEventListener('change', (e) => {
        const files = e.target.files;
        if (files.length > 0) {
          handleLogFile(files[0], cfg);
        }
      });
    });

    /**
     * Client-side validation and api submission for uploaded files
     * @param {File} file Uploaded file object
     * @param {object} cfg UI Configuration for progress tracking
     */
    async function handleLogFile(file, cfg) {
      const allowedExts = ['jsonl', 'txt', 'log', 'csv'];
      const ext = file.name.split('.').pop().toLowerCase();

      if (!allowedExts.includes(ext)) {
        window.SentinelComponents.showToast(`Unsupported format .${ext}. Only JSONL, CSV, and TXT/LOG supported.`, 'error');
        return;
      }

      // Max size limit validation (50MB)
      const maxSizeMB = 50;
      if (file.size > maxSizeMB * 1024 * 1024) {
        window.SentinelComponents.showToast(`File size exceeds limit of ${maxSizeMB}MB.`, 'error');
        return;
      }

      // UI state upload loading indicators
      if (cfg.status) cfg.status.style.display = 'block';
      if (cfg.fileName) cfg.fileName.innerText = `Analyzing ${file.name}...`;
      if (cfg.percentage) cfg.percentage.innerText = '30%';
      if (cfg.progress) cfg.progress.style.width = '30%';

      try {
        const results = await window.SentinelAPI.uploadLogs(file);
        if (cfg.percentage) cfg.percentage.innerText = '100%';
        if (cfg.progress) cfg.progress.style.width = '100%';
        
        window.SentinelComponents.showToast('Log file analyzed successfully!', 'success');
        
        // Return to dashboard and update components
        document.getElementById('tab-dashboard').click();
        updateDashboard(results);
        
        setTimeout(() => {
          if (cfg.status) cfg.status.style.display = 'none';
        }, 1500);
      } catch (err) {
        console.error('File upload failed:', err);
        window.SentinelComponents.showToast(err.message || 'Log analysis failed.', 'error');
        if (cfg.status) cfg.status.style.display = 'none';
      }
    }
  }

  /**
   * Updates all charts, KPI panels, warnings and tables with analysis results.
   * @param {object} data Analysis result dictionary
   */
  function updateDashboard(data) {
    if (!data) return;

    // Save configurations
    if (data.config) {
      state.currentThreshold = data.config.token_threshold || state.currentThreshold;
      state.restrictedResources = data.config.restricted_resources || state.restrictedResources;
      
      // Update form defaults to match
      document.getElementById('setting-threshold').value = state.currentThreshold;
      document.getElementById('setting-resources').value = state.restrictedResources.join(',');
    }

    // Compute stats summary
    const totalAlerts = (data.unauthorized_access || []).length;
    const criticalAlerts = (data.unauthorized_access || []).filter(a => a.severity === 'CRITICAL').length;
    const tokenBreaches = (data.token_warnings || []).filter(w => w.severity === 'CRITICAL').length;
    
    // Extrapolate unique users
    const usersSet = new Set();
    if (data.token_usage) {
      Object.keys(data.token_usage).forEach(u => usersSet.add(u));
    }
    (data.unauthorized_access || []).forEach(a => usersSet.add(a.user));
    const uniqueUsers = usersSet.size;

    // Render components
    window.SentinelComponents.renderKPICards({
      totalAlerts,
      criticalAlerts,
      tokenBreaches,
      uniqueUsers
    });

    window.SentinelComponents.renderAlertTable('access-table-container', data.unauthorized_access || []);
    window.SentinelComponents.renderThresholdWarnings('threshold-warnings-container', data.token_warnings || []);
    window.SentinelComponents.renderTopConsumers('consumers-container', data.top_consumers || [], state.currentThreshold);

    // Render Visualizations
    // 1. Severity pie chart counts
    const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    (data.unauthorized_access || []).forEach(alert => {
      const sev = alert.severity.toUpperCase();
      if (severityCounts[sev] !== undefined) {
        severityCounts[sev]++;
      }
    });
    window.SentinelCharts.createSeverityChart('chart-severities', severityCounts);

    // 2. Token timeline
    window.SentinelCharts.createTimelineChart('chart-timeline', data.usage_timeline || [], state.currentThreshold);
  }

  /**
   * Initiates websocket server connection.
   */
  function connectWebSocket() {
    const wsText = document.getElementById('ws-text');
    const wsDot = document.getElementById('ws-dot');
    const btnToggle = document.getElementById('btn-ws-toggle');

    if (state.ws) {
      state.ws.close();
      state.ws = null;
    }

    wsText.innerText = 'Live Server: Connecting...';
    wsDot.className = 'status-dot disconnected';
    btnToggle.innerText = 'Connect WebSocket';

    try {
      state.ws = new WebSocket(state.wsUrl);

      state.ws.onopen = () => {
        console.log('[WS] Connected to live event stream');
        wsText.innerText = 'Live Server: Connected';
        wsDot.className = 'status-dot connected';
        btnToggle.innerText = 'Disconnect WebSocket';
        state.wsReconnectAttempts = 0;
      };

      state.ws.onmessage = (event) => {
        try {
          const alert = JSON.parse(event.data);
          console.log('[WS] Realtime alert payload received:', alert);
          
          if (alert.type === 'access') {
            window.SentinelComponents.showToast(`SECURITY WARNING: Non-admin ${alert.user} attempted to access restricted resource ${alert.resource}!`, 'error');
          } else if (alert.type === 'token') {
            window.SentinelComponents.showToast(`TOKEN ABUSE: User ${alert.user} exceeded AI daily token limits!`, 'warning');
          }
          
          // Re-load demo data or cache analysis to update UI dynamically
          fetchAndRenderLast();
        } catch (e) {
          console.error('[WS] Parse payload failed:', e);
        }
      };

      state.ws.onclose = () => {
        console.log('[WS] Disconnected');
        wsText.innerText = 'Live Server: Disconnected';
        wsDot.className = 'status-dot disconnected';
        btnToggle.innerText = 'Connect WebSocket';
        state.ws = null;

        // Auto retry with backoff limit
        if (state.wsReconnectAttempts < state.wsMaxReconnectAttempts) {
          state.wsReconnectAttempts++;
          const delay = state.wsReconnectAttempts * 3000;
          console.log(`[WS] Reconnecting in ${delay / 1000}s...`);
          setTimeout(connectWebSocket, delay);
        }
      };

      state.ws.onerror = (err) => {
        console.error('[WS] Error:', err);
      };

    } catch (e) {
      console.error('[WS] Initialization failed:', e);
    }
  }

  /**
   * Renders a blank/empty dashboard state when no logs have been ingested yet.
   */
  function renderEmptyDashboard() {
    window.SentinelComponents.renderKPICards({
      totalAlerts: 0,
      criticalAlerts: 0,
      tokenBreaches: 0,
      uniqueUsers: 0
    });

    window.SentinelComponents.renderAlertTable('access-table-container', []);
    window.SentinelComponents.renderThresholdWarnings('threshold-warnings-container', []);
    window.SentinelComponents.renderTopConsumers('consumers-container', [], state.currentThreshold);

    // Render empty severity chart
    window.SentinelCharts.createSeverityChart('chart-severities', { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 });

    // Render empty timeline chart
    window.SentinelCharts.createTimelineChart('chart-timeline', [], state.currentThreshold);
  }

  /**
   * Refreshes the local dashboard displaying either cached or new data.
   */
  async function fetchAndRenderLast() {
    try {
      const cached = sessionStorage.getItem('last_analysis');
      if (cached) {
        const data = JSON.parse(cached).data;
        updateDashboard(data);
      } else {
        renderEmptyDashboard();
      }
    } catch (err) {
      console.warn('Refresh failed:', err);
      renderEmptyDashboard();
    }
  }

  /**
   * Refresh administrative names
   */
  async function fetchAdmins() {
    try {
      const admins = await window.SentinelAPI.getAdmins();
      state.adminsList = admins.all_admins || [];
      window.SentinelComponents.renderAdminList('admin-list-container', state.adminsList, removeAdminHandler);
    } catch (err) {
      console.error('Fetch admins failed:', err);
    }
  }

  /**
   * Delete admin handler triggers modal validation
   * @param {string} admin Username to delete
   */
  function removeAdminHandler(admin) {
    window.SentinelComponents.showModal(
      'Confirm Role Revocation',
      `Are you sure you want to demote ${admin} from admin? They will lose access to restricted zones immediately.`,
      async () => {
        try {
          await window.SentinelAPI.removeAdmin(admin);
          window.SentinelComponents.showToast(`${admin} demoted to regular user.`, 'success');
          fetchAdmins();
          fetchAndRenderLast(); // reload dashboard since rules changed
        } catch (e) {
          window.SentinelComponents.showToast(e.message || 'Demotion failed', 'error');
        }
      }
    );
  }

  /**
   * Core initialization entry point
   */
  async function init() {
    initTabs();
    initUploadZone();
    
    // WebSocket connect
    connectWebSocket();

    // Fetch initial Admins
    await fetchAdmins();

    // Hook settings form submit
    const formSettings = document.getElementById('form-settings');
    if (formSettings) {
      formSettings.addEventListener('submit', async (e) => {
        e.preventDefault();
        const threshold = parseInt(document.getElementById('setting-threshold').value, 10);
        const resources = document.getElementById('setting-resources').value.split(',').map(r => r.trim()).filter(Boolean);

        try {
          await window.SentinelAPI.updateSettings({
            token_threshold: threshold,
            restricted_resources: resources
          });
          window.SentinelComponents.showToast('Configuration applied and saved.', 'success');
          // Invalidate cache and reload
          sessionStorage.removeItem('last_analysis');
          fetchAndRenderLast();
        } catch (err) {
          window.SentinelComponents.showToast(err.message || 'Failed to update settings', 'error');
        }
      });
    }

    // Hook add admin form
    const formAddAdmin = document.getElementById('form-add-admin');
    if (formAddAdmin) {
      formAddAdmin.addEventListener('submit', async (e) => {
        e.preventDefault();
        const input = document.getElementById('input-new-admin');
        const username = input.value.trim().toUpperCase();
        if (!username) return;

        try {
          await window.SentinelAPI.addAdmin(username);
          window.SentinelComponents.showToast(`${username} promoted to system admin!`, 'success');
          input.value = '';
          fetchAdmins();
          fetchAndRenderLast(); // refresh analysis to clear access warnings for this user
        } catch (err) {
          window.SentinelComponents.showToast(err.message || 'Promotion failed', 'error');
        }
      });
    }

    // Toggle WebSocket manually from UI setting
    const wsToggle = document.getElementById('btn-ws-toggle');
    if (wsToggle) {
      wsToggle.addEventListener('click', () => {
        if (state.ws) {
          state.wsReconnectAttempts = state.wsMaxReconnectAttempts; // prevent auto-reconnect
          state.ws.close();
          window.SentinelComponents.showToast('WebSocket manually disconnected.', 'info');
        } else {
          state.wsReconnectAttempts = 0;
          connectWebSocket();
          window.SentinelComponents.showToast('WebSocket reconnecting...', 'info');
        }
      });
    }

    // Load demo data button
    const demoButtons = [
      document.getElementById('btn-load-demo'),
      document.getElementById('btn-load-demo-dashboard')
    ];
    demoButtons.forEach(btn => {
      if (btn) {
        btn.addEventListener('click', async () => {
          window.SentinelComponents.renderSkeleton('access-table-container', 'table');
          window.SentinelComponents.renderSkeleton('threshold-warnings-container', 'warnings');
          window.SentinelComponents.renderSkeleton('consumers-container', 'table');
          
          try {
            // Clear cache first to force regeneration
            sessionStorage.removeItem('demo_analysis');
            sessionStorage.removeItem('last_analysis');
            const data = await window.SentinelAPI.loadDemo();
            updateDashboard(data);
            window.SentinelComponents.showToast('Realistic logs generated and analyzed.', 'success');
          } catch (e) {
            window.SentinelComponents.showToast('Failed to generate demo data', 'error');
          }
        });
      }
    });

    // Load initial display data
    fetchAndRenderLast();
  }

  // Load App on DOM completion
  document.addEventListener('DOMContentLoaded', init);

})();
