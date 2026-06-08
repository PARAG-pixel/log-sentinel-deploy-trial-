/**
 * SentinelAI Component Rendering Module.
 * Dynamically builds HTML grids, lists, tables, skeletons and modals.
 * @namespace SentinelComponents
 */
(function() {
  'use strict';

  /**
   * Safe HTML escaping utility to neutralize XSS payloads.
   * @param {string} unsafe Raw string value
   * @returns {string} Escaped string safe for innerHTML insertion
   */
  function escapeHtml(unsafe) {
    if (unsafe === undefined || unsafe === null) return '';
    return String(unsafe)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  window.SentinelComponents = {
    /**
     * Renders animated shimmer skeleton loading templates inside a container.
     * @param {string} containerId HTML Element ID
     * @param {string} type Type of skeleton ('table', 'chart', 'warnings')
     */
    renderSkeleton(containerId, type = 'table') {
      const container = document.getElementById(containerId);
      if (!container) return;

      container.dataset.originalContent = container.innerHTML; // Backup
      
      let html = '';
      if (type === 'table') {
        html = `
          <div class="skeleton skeleton-table" style="margin-bottom:0.75rem;"></div>
          <div class="skeleton skeleton-text" style="width: 80%;"></div>
          <div class="skeleton skeleton-text" style="width: 90%;"></div>
          <div class="skeleton skeleton-text" style="width: 70%;"></div>
        `;
      } else if (type === 'chart') {
        html = `
          <div class="skeleton skeleton-chart" style="margin-bottom:0.75rem;"></div>
          <div style="display:flex; gap:0.5rem; justify-content:center;">
            <div class="skeleton skeleton-text" style="width: 30%;"></div>
            <div class="skeleton skeleton-text" style="width: 25%;"></div>
          </div>
        `;
      } else if (type === 'warnings') {
        html = `
          <div class="skeleton skeleton-text" style="height:3rem; margin-bottom:0.5rem;"></div>
          <div class="skeleton skeleton-text" style="height:3rem; margin-bottom:0.5rem;"></div>
          <div class="skeleton skeleton-text" style="height:3rem;"></div>
        `;
      }

      container.innerHTML = html;
    },

    /**
     * Restore original content or empty the container when loading finishes.
     * @param {string} containerId HTML Element ID
     */
    removeSkeleton(containerId) {
      const container = document.getElementById(containerId);
      if (!container) return;
      
      // Simply empty to ready container for actual renders
      container.innerHTML = '';
    },

    /**
     * Animate dashboard counter values smoothly.
     * @param {HTMLElement} element HTML Element to animate
     * @param {number} target Final integer target value
     * @param {number} duration Animation duration in ms
     */
    animateCounter(element, target, duration = 1000) {
      if (!element) return;
      const start = parseInt(element.innerText, 10) || 0;
      if (start === target) return;

      const startTime = performance.now();

      function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        // Ease-out quad formula
        const ease = progress * (2 - progress);
        const currentVal = Math.floor(start + ease * (target - start));
        element.innerText = currentVal.toLocaleString();

        if (progress < 1) {
          requestAnimationFrame(update);
        } else {
          element.innerText = target.toLocaleString();
        }
      }

      requestAnimationFrame(update);
    },

    /**
     * Updates the KPI overview card values.
     * @param {object} stats Stats object containing alert metrics
     */
    renderKPICards(stats) {
      this.animateCounter(document.getElementById('kpi-total-alerts'), stats.totalAlerts || 0);
      this.animateCounter(document.getElementById('kpi-critical-alerts'), stats.criticalAlerts || 0);
      this.animateCounter(document.getElementById('kpi-token-breaches'), stats.tokenBreaches || 0);
      this.animateCounter(document.getElementById('kpi-unique-users'), stats.uniqueUsers || 0);
    },

    /**
     * Renders the unauthorized access warning logs table.
     * @param {string} containerId HTML Container ID
     * @param {object[]} alerts List of access alerts
     */
    renderAlertTable(containerId, alerts) {
      const container = document.getElementById(containerId);
      if (!container) return;

      if (!alerts || alerts.length === 0) {
        container.innerHTML = `<p style="color:var(--text-muted); text-align:center; padding: 2rem 0;">No access alerts detected. System secure.</p>`;
        document.getElementById('badge-access-alerts-count').style.display = 'none';
        return;
      }

      // Show alert badge on tab title
      const badge = document.getElementById('badge-access-alerts-count');
      badge.innerText = alerts.length;
      badge.style.display = 'inline-block';

      let tableHtml = `
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>User</th>
              <th>IP Address</th>
              <th>Resource</th>
              <th>Severity</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
      `;

      alerts.forEach(alert => {
        // Formatting timestamp to local readability
        let timeStr = alert.timestamp;
        try {
          const date = new Date(alert.timestamp);
          timeStr = date.toLocaleString();
        } catch (e) {}

        const severityClass = `badge-${alert.severity.toLowerCase()}`;
        
        tableHtml += `
          <tr>
            <td>${escapeHtml(timeStr)}</td>
            <td style="font-weight:600;">${escapeHtml(alert.user)}</td>
            <td style="font-family:monospace; color:var(--text-secondary);">${escapeHtml(alert.ip)}</td>
            <td><code>${escapeHtml(alert.resource)}</code></td>
            <td><span class="badge ${severityClass}">${escapeHtml(alert.severity)}</span></td>
            <td style="font-size:0.85rem; color:var(--text-secondary); max-width:250px; overflow:hidden; text-overflow:ellipsis;">${escapeHtml(alert.description)}</td>
          </tr>
        `;
      });

      tableHtml += `
          </tbody>
        </table>
      `;

      container.innerHTML = tableHtml;
    },

    /**
     * Renders the warnings list for users breaching or approaching token usage limit.
     * @param {string} containerId HTML Container ID
     * @param {object[]} warnings Array of warning objects
     */
    renderThresholdWarnings(containerId, warnings) {
      const container = document.getElementById(containerId);
      if (!container) return;

      if (!warnings || warnings.length === 0) {
        container.innerHTML = `<p style="color:var(--text-muted); text-align:center; padding: 2rem 0;">All users are within safe limits.</p>`;
        return;
      }

      let html = '';
      warnings.forEach(warning => {
        const isCritical = warning.severity === 'CRITICAL';
        const itemClass = isCritical ? 'warning-item critical' : 'warning-item';
        const progressClass = isCritical ? 'progress-danger' : 'progress-warning';
        
        // Progress percentage capped at 100% for bar rendering
        const barWidth = Math.min(warning.percentage, 100);

        html += `
          <div class="${itemClass}">
            <div class="warning-header">
              <span class="warning-user">${escapeHtml(warning.user)}</span>
              <span class="badge ${isCritical ? 'badge-critical' : 'badge-medium'}">${escapeHtml(warning.severity)}</span>
            </div>
            <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.85rem;">
              <span class="warning-usage">Usage: ${warning.total_tokens.toLocaleString()} / ${warning.threshold.toLocaleString()} tokens</span>
              <span style="font-weight:600; color:${isCritical ? 'var(--color-danger)' : 'var(--color-warning)'}">${Math.round(warning.percentage)}%</span>
            </div>
            <div class="progress-bar-container">
              <div class="progress-bar ${progressClass}" style="width: ${barWidth}%;"></div>
            </div>
            <div class="warning-ips">Accessed via: ${escapeHtml(warning.ips.join(', '))}</div>
          </div>
        `;
      });

      container.innerHTML = html;
    },

    /**
     * Renders top consumers metrics list.
     * @param {string} containerId HTML Container ID
     * @param {object[]} consumers List of consumers
     * @param {number} currentThreshold Configured daily limit
     */
    renderTopConsumers(containerId, consumers, currentThreshold) {
      const container = document.getElementById(containerId);
      if (!container) return;

      if (!consumers || consumers.length === 0) {
        container.innerHTML = `<p style="color:var(--text-muted); text-align:center; padding: 2rem 0;">No usage records compiled yet.</p>`;
        return;
      }

      let html = `
        <table>
          <thead>
            <tr>
              <th>Rank</th>
              <th>User</th>
              <th>Tokens Used</th>
              <th>IP Addresses</th>
            </tr>
          </thead>
          <tbody>
      `;

      consumers.forEach((c, index) => {
        const pct = (c.total_tokens / currentThreshold) * 100;
        const color = pct >= 100 ? 'var(--color-danger)' : pct >= 80 ? 'var(--color-warning)' : 'var(--accent-teal)';

        html += `
          <tr>
            <td style="font-weight:700; color:var(--text-muted);">#${index + 1}</td>
            <td style="font-weight:600;">${escapeHtml(c.user)}</td>
            <td>
              <div style="display:flex; flex-direction:column; gap:0.2rem;">
                <span style="font-weight:600; color:${color};">${c.total_tokens.toLocaleString()}</span>
                <div class="progress-bar-container" style="height:3px;">
                  <div class="progress-bar" style="width:${Math.min(pct, 100)}%; background-color:${color};"></div>
                </div>
              </div>
            </td>
            <td style="font-family:monospace; font-size:0.8rem; color:var(--text-secondary);">${escapeHtml(c.ips.join(', '))}</td>
          </tr>
        `;
      });

      html += `</tbody></table>`;
      container.innerHTML = html;
    },

    /**
     * Renders list of admins.
     * @param {string} containerId HTML Container ID
     * @param {string[]} adminList List of admin usernames
     * @param {function} onRemove Callback when an admin delete button is clicked
     */
    renderAdminList(containerId, adminList, onRemove) {
      const container = document.getElementById(containerId);
      if (!container) return;

      // Ensure PARAG and ALIZA are shown as immutable default admins
      const defaultAdmins = ['PARAG', 'ALIZA'];
      
      let html = '';
      
      // Safe fallback if adminList is not an array
      const safeAdminList = Array.isArray(adminList) ? adminList : [];
      
      // Filter out duplicate display if server returns defaults
      const displayAdmins = [...new Set([...defaultAdmins, ...safeAdminList.map(a => typeof a === 'string' ? a.toUpperCase() : '')])].filter(Boolean);

      displayAdmins.forEach(admin => {
        const isDefault = defaultAdmins.includes(admin);
        
        html += `
          <div class="admin-item">
            <span class="admin-name">
              ${escapeHtml(admin)} 
              <span class="admin-name-badge">${isDefault ? 'IMMUTABLE DEFAULT' : 'TEMPORARY'}</span>
            </span>
            ${!isDefault ? `
              <button class="btn btn-secondary btn-small btn-danger" aria-label="Remove admin role from ${escapeHtml(admin)}" data-admin="${escapeHtml(admin)}">
                Remove
              </button>
            ` : ''}
          </div>
        `;
      });

      container.innerHTML = html;

      // Wire events for non-default admin deletes
      if (onRemove) {
        container.querySelectorAll('.btn-danger').forEach(btn => {
          btn.addEventListener('click', (e) => {
            const admin = e.target.dataset.admin;
            onRemove(admin);
          });
        });
      }
    },

    /**
     * Shows a modal dialog popup.
     * @param {string} title Modal Header
     * @param {string} content Modal Body Text
     * @param {function} onConfirm Success confirmation callback
     */
    showModal(title, content, onConfirm) {
      const overlay = document.getElementById('confirm-modal-overlay');
      const titleEl = document.getElementById('modal-title');
      const contentEl = document.getElementById('modal-content');
      const cancelBtn = document.getElementById('btn-modal-cancel');
      const confirmBtn = document.getElementById('btn-modal-confirm');

      if (!overlay || !titleEl || !contentEl || !cancelBtn || !confirmBtn) return;

      titleEl.innerText = title;
      contentEl.innerText = content;

      overlay.classList.add('active');

      const closeHandler = () => {
        overlay.classList.remove('active');
        // Clean event listeners to prevent duplicate triggers
        confirmBtn.removeEventListener('click', confirmHandler);
        cancelBtn.removeEventListener('click', closeHandler);
      };

      const confirmHandler = () => {
        onConfirm();
        closeHandler();
      };

      confirmBtn.addEventListener('click', confirmHandler);
      cancelBtn.addEventListener('click', closeHandler);
    },

    /**
     * Renders a toast message at the top-right overlay.
     * @param {string} message Text message
     * @param {string} type Alert type ('success', 'warning', 'error', 'info')
     */
    showToast(message, type = 'info') {
      const container = document.getElementById('toast-container');
      if (!container) return;

      const toast = document.createElement('div');
      toast.className = `toast ${type}`;
      
      let icon = '';
      if (type === 'success') icon = '✓';
      else if (type === 'warning') icon = '⚠';
      else if (type === 'error') icon = '✖';
      else icon = 'ℹ';

      toast.innerHTML = `
        <span style="font-weight:700; font-size:1.1rem; line-height:1;">${icon}</span>
        <span style="flex:1;">${message}</span>
      `;

      container.appendChild(toast);

      // Auto self-destruct after 4 seconds
      setTimeout(() => {
        toast.style.animation = 'slideIn 0.3s cubic-bezier(0.16, 1, 0.3, 1) reverse';
        setTimeout(() => {
          toast.remove();
        }, 300);
      }, 4000);
    }
  };

})();
