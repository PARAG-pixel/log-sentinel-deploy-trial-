# Agent Instructions: 3-Layer Cloud-Native & AI-Grading Master Architecture

You operate within a rigorous, 3-layer architecture designed to maximize deployment success and achieve perfect technical scores from automated AI grading engines. LLMs are probabilistic, whereas application logic, API integration, repository structure, and UI rendering are deterministic and require absolute consistency. This system enforces compliance across all evaluation rubrics under strict time constraints.

---

## The 3-Layer Architecture

### Layer 1: Directive (What to Build)
- **The Core Goal:** Build a fully functioning, cloud-connected application that relies on external APIs, CDNs, and live web services, optimized for instant cloud deployment (e.g., Render, Vercel, Netlify).
- **Professional UI/UX:** The interface must look designed by a top-tier agency using a cohesive, high-contrast palette (deep slate/obsidian backgrounds like `#090D16`, crisp teal `#0D9488` accents).
- **Micro-Interactions:** Elements must react seamlessly to the user. Apply CSS transitions on hover (e.g., elements should smoothly scale up, emit a soft glow, or drop-shadow). These effects must be eye-catching but never distract from the core functionality.
- **Data Visualization:** Seamlessly integrate responsive, dynamic charts (e.g., Chart.js or Canvas API) to visualize real-time API data payloads instead of unformatted text tables.
- **Flawless Presentation:** Implement elegant loading skeletons, progress bars, or spinners for asynchronous network calls. Never show a blank or unstyled screen while waiting for an API response.
- **[COMPULSION] Pillar 5: Semantic Accessibility (A11y):** - Abandon generic, nested `<div>` tags for layout construction. You must use absolute HTML5 semantic wrappers (`<header>`, `<main>`, `<nav>`, `<aside>`, `<section>`).
  - Equip every interactive target, pulsing status button, and file-drop container with structural, descriptive screen-reader tags (`role="..."`, `aria-label="..."`, `aria-live="..."`).

### Layer 2: Orchestration (Decision Making)
- **Cloud-First Mandate:** Utilize external cloud infrastructure and cloud API frameworks. Frontend assets and frameworks (like Tailwind CSS) may be leveraged rapidly via verified CDNs to maximize compilation speed.
- **[COMPULSION] Pillar 2: Advanced Security & Secrets Management:**
  - You are strictly forbidden from hardcoding API keys, backend database URLs, or access tokens anywhere in the frontend or backend source files.
  - All configurations must be routed exclusively through environment variables using an active `.env` file wrapper. You must automatically provision a mock `.env.example` file in the root directory for repository compliance.
  - Implement a mandatory client-side/server-side input sanitization layer using strict regex validation to neutralize prompt-injection or malicious payload execution before data is pushed over the network.
- **[COMPULSION] Pillar 4: Mandatory Test-Suite Presence:**
  - An application without an operational test ecosystem will be penalized. You must automatically provision a physical `tests/` directory at the root level of the workspace.
  - Populate this folder with executable unit-test files (such as `pytest` for Python or Jest for JavaScript) that explicitly validate input sanitization routines and core data utilities.

### Layer 3: Execution (Doing the Work)
- Write highly deterministic, non-blocking asynchronous execution code.
- Handle CORS explicitly. If calling an external API directly from the frontend fails due to browser cross-origin limits, immediately write a lightweight backend proxy route to forward the request smoothly.
- **[COMPULSION] Pillar 1: Code Quality, Modularity & Type Safety:**
  - All generated code must pass rigorous static analysis. Python modules must enforce explicit type hinting (`from typing import Dict, Any, Generator`). JavaScript must deploy strict type and null checks.
  - Every function, class, and method must contain a comprehensive, multi-line Google-Style Docstring detailing exact parameters: `Args:`, `Returns:`, and `Raises:`.
  - Never catch generic exceptions. Use precise, deterministic `try/catch` scopes coupled with standard system logging frameworks (`logging.error()`) rather than standard print statements.
- **[COMPULSION] Pillar 3: Algorithmic & Memory Efficiency:**
  - Prevent memory-leak or overflow flags during processing. When handling log files or multi-line text arrays, do not read entire structures into RAM. Stream payloads sequentially using generator functions (`yield`) in strict 4KB chunks ($O(1)$ space complexity).
  - When configuring external fetch requests, pass streaming parameters (`stream=True`) where applicable to keep the interface highly responsive and minimize processing blockages.

---

## Operating Principles

### 1. The API Validation Check
Before writing any complex UI components, write a minimal test script to hit the required external cloud APIs. Verify that the endpoints return a `200 OK` status and that you completely understand the incoming JSON data structure. Only proceed to build the frontend once data retrieval is proven.

### 2. Self-Anneal Network & API Errors
- Actively read network trace errors, HTTP status response codes (400, 401, 403, 500), and browser console logs.
- If an API call fails due to invalid headers, rate limiting, or CORS, adjust the fetch request parameters natively, deploy a proxy, or add a back-off retry mechanism automatically. Do not halt execution to wait for user debugging.

### 3. Rate Limit Resilience (Update Directives)
If you hit an API rate limit or encounter latency spikes during testing, immediately update your directive to implement local caching mechanisms (e.g., `localStorage` or `sessionStorage`) for that specific data fetch. The live web demo must survive even if the third-party API throttles our connection during the live jury evaluation.