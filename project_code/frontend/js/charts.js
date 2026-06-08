/**
 * SentinelAI Chart.js Visualizations Module.
 * Creates responsive, high-contrast, premium styled charts.
 * @namespace SentinelCharts
 */
(function() {
  'use strict';

  // Map to store current active Chart instances
  const activeCharts = {};

  /**
   * Destroys an active chart instance by key if it exists
   * @param {string} key Chart key name
   */
  function destroyChart(key) {
    if (activeCharts[key]) {
      activeCharts[key].destroy();
      delete activeCharts[key];
    }
  }

  window.SentinelCharts = {
    /**
     * Clean up all active Chart.js instances to prevent memory leaks or canvas reuse errors.
     */
    destroyAll() {
      Object.keys(activeCharts).forEach(key => {
        destroyChart(key);
      });
    },

    /**
     * Doughnut Chart displaying unauthorized access alerts by severity level.
     * @param {string} canvasId HTML Canvas ID
     * @param {object} severityCounts Dict of severities {CRITICAL: 5, HIGH: 3, MEDIUM: 2}
     */
    createSeverityChart(canvasId, severityCounts) {
      destroyChart('severity');
      const ctx = document.getElementById(canvasId);
      if (!ctx) return;

      const labels = ['Critical', 'High', 'Medium', 'Low'];
      const data = [
        severityCounts.CRITICAL || 0,
        severityCounts.HIGH || 0,
        severityCounts.MEDIUM || 0,
        severityCounts.LOW || 0
      ];

      // If no data, render an empty/muted doughnut state
      const total = data.reduce((a, b) => a + b, 0);
      const displayData = total > 0 ? data : [0, 0, 0, 1];
      const displayColors = total > 0 
        ? ['#EF4444', '#F97316', '#F59E0B', '#10B981'] // Red, Orange, Amber, Green
        : ['rgba(30, 41, 59, 0.4)']; // Slate spacer

      activeCharts['severity'] = new Chart(ctx, {
        type: 'doughnut',
        data: {
          labels: total > 0 ? labels : ['No Warnings'],
          datasets: [{
            data: displayData,
            backgroundColor: displayColors,
            borderColor: '#0F1629',
            borderWidth: 2,
            hoverOffset: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: 'bottom',
              labels: {
                color: '#94A3B8',
                font: { family: 'Inter', size: 11, weight: '500' },
                padding: 15
              }
            },
            tooltip: {
              enabled: total > 0,
              backgroundColor: '#1E293B',
              titleColor: '#FFF',
              bodyColor: '#E2E8F0',
              borderColor: 'rgba(13, 148, 136, 0.2)',
              borderWidth: 1
            }
          },
          cutout: '65%'
        }
      });
    },

    /**
     * Bar Chart with line threshold representing hourly token consumption.
     * @param {string} canvasId HTML Canvas ID
     * @param {object[]} timelineData Array of hourly items [{hour: "10:00", total_tokens: 4500}]
     * @param {number} dailyThreshold Current configured threshold limit
     */
    createTimelineChart(canvasId, timelineData, dailyThreshold) {
      destroyChart('timeline');
      const ctx = document.getElementById(canvasId);
      if (!ctx) return;

      // Ensure chronological ordering or padding if data is sparse
      const labels = timelineData.map(item => item.hour);
      const tokens = timelineData.map(item => item.total_tokens);
      
      // Hourly limit is calculated as the total daily limit / 24 for a baseline overlay
      const hourlyBaselineLimit = Math.round(dailyThreshold / 24);
      const limitLine = Array(timelineData.length).fill(hourlyBaselineLimit);

      activeCharts['timeline'] = new Chart(ctx, {
        type: 'bar',
        data: {
          labels: labels,
          datasets: [
            {
              label: 'Tokens Consumed',
              data: tokens,
              backgroundColor: 'rgba(13, 148, 136, 0.65)',
              borderColor: '#0D9488',
              borderWidth: 1,
              borderRadius: 4,
              order: 2
            },
            {
              label: 'Hourly Threshold Limit Baseline',
              data: limitLine,
              type: 'line',
              borderColor: '#EF4444',
              borderWidth: 1.5,
              borderDash: [5, 5],
              pointStyle: 'none',
              pointRadius: 0,
              fill: false,
              order: 1
            }
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: {
              grid: { color: 'rgba(255, 255, 255, 0.03)' },
              ticks: { color: '#94A3B8', font: { family: 'Inter', size: 10 } }
            },
            y: {
              grid: { color: 'rgba(255, 255, 255, 0.03)' },
              ticks: { color: '#94A3B8', font: { family: 'Inter', size: 10 } },
              beginAtZero: true
            }
          },
          plugins: {
            legend: {
              position: 'top',
              labels: {
                color: '#94A3B8',
                font: { family: 'Inter', size: 11, weight: '500' }
              }
            },
            tooltip: {
              backgroundColor: '#1E293B',
              titleColor: '#FFF',
              bodyColor: '#E2E8F0',
              borderColor: 'rgba(13, 148, 136, 0.2)',
              borderWidth: 1
            }
          }
        }
      });
    },

    /**
     * Horizontal Bar Chart showing the top consumers of tokens.
     * @param {string} canvasId HTML Canvas ID
     * @param {object[]} consumers Array of users [{user: "MIKE_OPS", total_tokens: 35000}]
     */
    createTopConsumersChart(canvasId, consumers) {
      destroyChart('consumers');
      const ctx = document.getElementById(canvasId);
      if (!ctx) return;

      const labels = consumers.map(c => c.user);
      const data = consumers.map(c => c.total_tokens);

      activeCharts['consumers'] = new Chart(ctx, {
        type: 'bar',
        data: {
          labels: labels,
          datasets: [{
            label: 'Total Tokens Used',
            data: data,
            backgroundColor: 'rgba(20, 184, 166, 0.7)',
            borderColor: '#14B8A6',
            borderWidth: 1,
            borderRadius: 4
          }]
        },
        options: {
          indexAxis: 'y', // Makes it a horizontal bar chart
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: {
              grid: { color: 'rgba(255, 255, 255, 0.03)' },
              ticks: { color: '#94A3B8', font: { family: 'Inter', size: 10 } },
              beginAtZero: true
            },
            y: {
              grid: { display: false },
              ticks: { color: '#94A3B8', font: { family: 'Inter', size: 10 } }
            }
          },
          plugins: {
            legend: { display: false },
            tooltip: {
              backgroundColor: '#1E293B',
              titleColor: '#FFF',
              bodyColor: '#E2E8F0',
              borderColor: 'rgba(13, 148, 136, 0.2)',
              borderWidth: 1
            }
          }
        }
      });
    }
  };

})();
