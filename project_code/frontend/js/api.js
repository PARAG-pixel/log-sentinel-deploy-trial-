/**
 * SentinelAI API Integration Module.
 * Provides wrappers for all REST endpoints with automatic retry support and caching.
 * @namespace SentinelAPI
 */
(function() {
  'use strict';

  const CACHE_TTL = 300000; // 5 minutes cache TTL in milliseconds

  /**
   * Helper function to cache API responses in SessionStorage
   * @param {string} key Cache key
   * @param {any} value Data to store
   */
  function setCache(key, value) {
    try {
      const cacheObj = {
        timestamp: Date.now(),
        data: value
      };
      sessionStorage.setItem(key, JSON.stringify(cacheObj));
    } catch (e) {
      console.warn('Cache write failed:', e);
    }
  }

  /**
   * Helper function to fetch cached API responses from SessionStorage
   * @param {string} key Cache key
   * @returns {any|null} Cached data or null if invalid or expired
   */
  function getCache(key) {
    try {
      const cached = sessionStorage.getItem(key);
      if (!cached) return null;
      const parsed = JSON.parse(cached);
      if (Date.now() - parsed.timestamp < CACHE_TTL) {
        return parsed.data;
      }
      sessionStorage.removeItem(key); // clear expired cache
    } catch (e) {
      console.warn('Cache read failed:', e);
    }
    return null;
  }

  /**
   * Generic fetch wrapper with exponential backoff retries
   * @param {string} url Request URL
   * @param {RequestInit} options Fetch options
   * @param {number} maxRetries Max number of retry attempts
   * @param {number} delay Initial delay in milliseconds
   * @returns {Promise<any>} Parsed JSON response
   */
  async function fetchWithRetry(url, options = {}, maxRetries = 3, delay = 500) {
    let attempts = 0;
    while (attempts < maxRetries) {
      try {
        const response = await fetch(url, options);
        if (!response.ok) {
          // If server error, throw to trigger catch/retry block
          throw new Error(`HTTP error! Status: ${response.status}`);
        }
        return await response.json();
      } catch (error) {
        attempts++;
        console.warn(`[API] Attempt ${attempts} failed for url ${url}:`, error.message);
        if (attempts >= maxRetries) {
          console.error(`[API] Max retries reached for ${url}`);
          throw error;
        }
        // Wait with exponential backoff
        await new Promise(resolve => setTimeout(resolve, delay * Math.pow(2, attempts - 1)));
      }
    }
  }

  // Exposed API Methods
  window.SentinelAPI = {
    /**
     * Trigger backend log file upload and analysis
     * @param {File} file Log file descriptor
     * @returns {Promise<any>} Aggregated analysis results
     */
    async uploadLogs(file) {
      const formData = new FormData();
      formData.append('file', file);
      
      const options = {
        method: 'POST',
        body: formData
      };
      
      // Do not use retry on upload files, upload might be heavy
      const response = await fetch('/api/analyze', options);
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({ detail: 'Upload analysis failed.' }));
        throw new Error(errorData.detail || `Upload failed with status ${response.status}`);
      }
      const data = await response.json();
      setCache('last_analysis', data);
      return data;
    },

    /**
     * Trigger demo log generation and analysis
     * @returns {Promise<any>} Aggregated analysis results
     */
    async loadDemo() {
      const cache = getCache('demo_analysis');
      if (cache) {
        console.log('[API] Returning cached demo data');
        return cache;
      }

      const data = await fetchWithRetry('/api/demo', { method: 'GET' });
      setCache('demo_analysis', data);
      setCache('last_analysis', data);
      return data;
    },

    /**
     * Update active rules, thresholds, or restricted resources
     * @param {object} settings Settings object
     * @param {number} settings.token_threshold Daily token limit
     * @param {string[]} settings.restricted_resources Array of restricted security zones
     * @returns {Promise<any>} Update confirmation response
     */
    async updateSettings(settings) {
      const options = {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(settings)
      };
      const data = await fetchWithRetry('/api/settings', options);
      // Invalidate caches since settings changed
      sessionStorage.removeItem('demo_analysis');
      sessionStorage.removeItem('last_analysis');
      return data;
    },

    /**
     * Fetch list of active admins
     * @returns {Promise<string[]>} Array of admin usernames
     */
    async getAdmins() {
      const cache = getCache('admin_list');
      if (cache) return cache;

      const data = await fetchWithRetry('/api/admins', { method: 'GET' });
      setCache('admin_list', data);
      return data;
    },

    /**
     * Add username to administrative list
     * @param {string} username Username to promote
     * @returns {Promise<any>} Promotion confirmation
     */
    async addAdmin(username) {
      const sanitizedUsername = username.trim().toUpperCase();
      if (!sanitizedUsername) throw new Error('Username cannot be empty.');
      
      const options = {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: sanitizedUsername })
      };
      
      const data = await fetchWithRetry('/api/admins', options);
      sessionStorage.removeItem('admin_list'); // invalidate cache
      return data;
    },

    /**
     * Delete username from administrative list
     * @param {string} username Username to demote
     * @returns {Promise<any>} Demotion confirmation
     */
    async removeAdmin(username) {
      const sanitizedUsername = username.trim().toUpperCase();
      const options = {
        method: 'DELETE'
      };
      const data = await fetchWithRetry(`/api/admins/${encodeURIComponent(sanitizedUsername)}`, options);
      sessionStorage.removeItem('admin_list'); // invalidate cache
      return data;
    },

    /**
     * Query API Server Health status
     * @returns {Promise<any>} Health status dict
     */
    async healthCheck() {
      return await fetchWithRetry('/api/health', { method: 'GET' }, 1, 100);
    }
  };

})();
