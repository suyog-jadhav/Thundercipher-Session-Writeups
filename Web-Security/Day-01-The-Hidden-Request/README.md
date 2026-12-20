# Day 1 — The Hidden Request (Writeup & Concept Guide)

> **Series:** 7-Day Web Security CTF Lab Plan · **Format:** `ThunderCipher{...}` (4 Flags)  
> **Difficulty:** Easy · **Topics:** HTTP, HTTPS, DNS, Browser DevTools, `curl`, Burp Suite

---

## Table of Contents

- [Overview](#overview)
- [Core Concepts for Beginners](#core-concepts-for-beginners)
  - [1. Anatomy of an HTTP Request & Response](#1-anatomy-of-an-http-request--response)
  - [2. HTTP Status Codes You Must Know](#2-http-status-codes-you-must-know)
  - [3. Why Browsers Hide Redirects](#3-why-browsers-hide-redirects)
  - [4. DNS & Virtual Hosting (`Host` Header)](#4-dns--virtual-hosting-host-header)
- [Walkthrough](#walkthrough)
  - [Flag 1 — Unusual Response Header (`/`)](#flag-1--unusual-response-header-)
  - [Flag 2 — The Hidden Redirect (`/legacy-portal`)](#flag-2--the-hidden-redirect-legacy-portal)
  - [Flag 3 — HTTP Methods & Custom Headers (`/api/diagnostics`)](#flag-3--http-methods--custom-headers-apidiagnostics)
  - [Flag 4 — Virtual Host Routing (`Host: admin.portal.local`)](#flag-4--virtual-host-routing-host-adminportallocal)
- [Flag Summary](#flag-summary)
- [Defensive Takeaways](#defensive-takeaways)

---

## Overview

When you visit a website, your browser only renders the **response body** (the HTML, CSS, and JavaScript). However, every page load involves a conversation between your client and the web server made up of **HTTP methods, paths, status codes, and headers**.

In this lab, NexusCorp deployed an internal portal at `http://localhost:8001`. Everything looks normal on screen, but **4 flags** are hidden inside the application's HTTP communication.

| Flag | Endpoint / Target | Concept |
| :--- | :--- | :--- |
| **Flag 1** | `GET /` | Inspecting HTTP response headers |
| **Flag 2** | `GET /legacy-portal` | Catching `302` redirect headers before auto-follow |
| **Flag 3** | `OPTIONS` / `POST /api/diagnostics` | HTTP methods (`405`, `204`, `403`) & custom request headers |
| **Flag 4** | `GET /` with `Host: admin.portal.local` | DNS & virtual host routing via the `Host` header |

---

## Core Concepts for Beginners

### 1. Anatomy of an HTTP Request & Response

Every HTTP exchange has two parts:
1. **Start line** (Method + Path in a request; Status Code in a response)
2. **Headers** (`Key: Value` metadata pairs)
3. **Body** (optional payload, such as HTML or JSON)

```mermaid
sequenceDiagram
    participant C as Client (Browser / curl / Burp)
    participant S as Web Server (localhost:8001)

    C->>S: GET / HTTP/1.1<br/>Host: localhost:8001
    S-->>C: HTTP/1.1 200 OK<br/>X-Debug-Notice: ThunderCipher{...}<br/>[HTML Body]
```

> [!TIP]
> Developers often leave debugging headers (`X-Debug-*`, `X-Powered-By`, `X-Backend-Server`) enabled in staging or production. These never appear on the rendered webpage—you must inspect the raw HTTP headers to see them.

---

### 2. HTTP Status Codes You Must Know

| Code | Name | Meaning in Web Security |
| :--- | :--- | :--- |
| `200` | **OK** | Request succeeded; response body contains the resource. |
| `204` | **No Content** | Request succeeded, but there is no response body—check the **headers**! |
| `302` | **Found (Redirect)** | Resource moved temporarily; look at the `Location` header. |
| `403` | **Forbidden** | Server understood the request, but you are missing required authorization or headers. |
| `405` | **Method Not Allowed** | The endpoint exists, but not for the HTTP method you used (check the `Allow` header). |

---

### 3. Why Browsers Hide Redirects

When a server replies with `302 Found` and `Location: /maintenance`, your browser immediately sends a second request to `/maintenance` and replaces the page. By default, many DevTools views clear or hide the intermediate response unless **Preserve log** is enabled.

```mermaid
flowchart LR
    A["Client: GET /legacy-portal"] --> B["Server: 302 Found<br/>Location: /maintenance<br/>X-Redirect-Secret: Flag 2"]
    B -->|Browser auto-follows| C["Client: GET /maintenance"]
    C --> D["Server: 200 OK<br/>Maintenance Page"]
```

---

### 4. DNS & Virtual Hosting (`Host` Header)

A single web server IP address (like `127.0.0.1` or `localhost`) can host multiple websites at the same time. How does the server know which site you want? It reads the HTTP **`Host`** header!

Normally, DNS resolves a domain (e.g., `admin.portal.local`) to an IP address, and your browser puts that domain in the `Host` header. With `curl` or Burp Suite, you can manually set `Host: admin.portal.local` while still connecting to `localhost:8001`—no DNS server or `/etc/hosts` edit required.

---

## Walkthrough

### Flag 1 — Unusual Response Header (`/`)

**Goal:** Inspect the HTTP response headers returned when loading the homepage.

#### Method A: Browser DevTools
1. Open `http://localhost:8001/` in your browser.
2. Open **DevTools** (`F12` or `Ctrl+Shift+I`) → **Network** tab.
3. Reload the page (`Ctrl+R`), click the first request (`localhost` / `/`), and view **Response Headers**.

![Flag 1 in Browser DevTools](./screenshots/flag1_devtool.png)

#### Method B: `curl`
Use `-I` (headers only) or `-i` (headers + body):

```bash
curl -I http://localhost:8001/
```

![Flag 1 using curl](./screenshots/flag1_curl.png)

#### Method C: Burp Suite
Intercept or view the `GET /` request in **Proxy → HTTP history** and inspect the **Response** pane.

![Flag 1 in Burp Suite](./screenshots/flag1_burp.png)

> [!NOTE]
> **Flag 1:** `ThunderCipher{h34d3rs_n3v3r_l1e_1n_d3vt00ls}`

---

### Flag 2 — The Hidden Redirect (`/legacy-portal`)

**Goal:** Catch the `302 Found` intermediate response before the browser redirects to `/maintenance`.

#### Method A: Browser DevTools
1. In **DevTools → Network**, enable **Preserve log** so the redirect request isn't cleared.
2. Click **Legacy Employee Directory** (`/legacy-portal`) on the homepage.
3. Click the `302` `/legacy-portal` entry (not `/maintenance`) and check **Response Headers**.

![Flag 2 in Browser DevTools](./screenshots/flag2_devtool.png)

#### Method B: `curl`
By default, `curl` does **not** follow redirects unless you pass `-L`. That makes it ideal for inspecting `302` responses:

```bash
curl -i http://localhost:8001/legacy-portal
```

![Flag 2 using curl](./screenshots/flag2_curl.png)

#### Method C: Burp Suite
Check **Proxy → HTTP history** for the `302 Found` entry on `/legacy-portal` to see `X-Redirect-Secret`.

![Flag 2 in Burp Suite](./screenshots/flag2_burp.png)

> [!NOTE]
> **Flag 2:** `ThunderCipher{f0ll0w_th3_r3d1r3ct_ch41n}`

---

### Flag 3 — HTTP Methods & Custom Headers (`/api/diagnostics`)

**Goal:** Discover why `/api/diagnostics` rejects `GET`, probe allowed methods, and supply the required header.

Clicking **Run System Diagnostics** on the homepage triggers `GET /api/diagnostics`, which returns **`405 Method Not Allowed`** along with:

```http
Allow: OPTIONS, POST
```

#### Step 1: Probe with `OPTIONS`
Send an `OPTIONS` request to see what the server expects:

```bash
curl -i -X OPTIONS http://localhost:8001/api/diagnostics
```

The server responds with **`204 No Content`** and a developer note in the headers:

```http
X-Dev-Note: Send POST /api/diagnostics with header 'X-Internal-Access: dev-portal'
```

*(Sending `POST` without that header returns `403 Forbidden` with `X-Required-Header: X-Internal-Access`.)*

#### Step 2: Send `POST` with the Custom Header

```bash
curl -i -X POST -H "X-Internal-Access: dev-portal" http://localhost:8001/api/diagnostics
```

![Flag 3 using curl](./screenshots/flag3_curl.png)

#### Burp Suite Repeater
Send the `/api/diagnostics` request to **Repeater** (`Ctrl+R`), change the method to `OPTIONS` to read `X-Dev-Note`, then change it to `POST` and add `X-Internal-Access: dev-portal`.

![Flag 3 in Burp Suite](./screenshots/flag3_burp.png)

> [!NOTE]
> **Flag 3:** `ThunderCipher{curl_c4n_sp34k_http_m3th0ds}`

---

### Flag 4 — Virtual Host Routing (`Host: admin.portal.local`)

**Goal:** Access the internal administrative virtual host discovered on `/maintenance`.

When you land on `/maintenance` (from Flag 2), the page mentions:
> *"Staff note: administrative routing uses `admin.portal.local`."*

The `/maintenance` response also includes the header:
```http
X-VHost-Hint: Internal admin vhost: admin.portal.local
```

#### Method A: `curl`
Override the `Host` header while connecting to `localhost:8001`:

```bash
curl -i -H "Host: admin.portal.local" http://localhost:8001/
```

![Flag 4 using curl](./screenshots/flag4_curl.png)

#### Method B: Burp Suite Repeater
In **Repeater**, send `GET / HTTP/1.1` to `localhost:8001`, replace `Host: localhost:8001` with `Host: admin.portal.local`, and click **Send**.

![Flag 4 in Burp Suite](./screenshots/flag4_burp.png)

> [!NOTE]
> **Flag 4:** `ThunderCipher{dns_and_h0st_h34d3rs_unl0ck_vh0sts}`

---

## Flag Summary

| # | Flag | Technique Used |
| :-: | :--- | :--- |
| 1 | `ThunderCipher{h34d3rs_n3v3r_l1e_1n_d3vt00ls}` | Inspecting HTTP response headers on `/` |
| 2 | `ThunderCipher{f0ll0w_th3_r3d1r3ct_ch41n}` | Inspecting `302` redirect headers before following |
| 3 | `ThunderCipher{curl_c4n_sp34k_http_m3th0ds}` | `405` → `OPTIONS` → `POST` with custom header |
| 4 | `ThunderCipher{dns_and_h0st_h34d3rs_unl0ck_vh0sts}` | Virtual host routing via `Host` header |

---

## Defensive Takeaways

1. **Strip debug headers in production:** Never ship `X-Debug-*`, internal notes, or version banners (`X-Powered-By`) in HTTP responses.
2. **Audit redirect responses:** Intermediate `301`/`302`/`307` responses can still leak sensitive headers or bodies even if browsers immediately navigate away.
3. **Never rely on custom headers for authentication:** Headers like `X-Internal-Access` can be forged trivially by any client; enforce real authentication and authorization server-side.
4. **Isolate internal virtual hosts:** Don't expose admin vhosts on public-facing web servers where an attacker can reach them simply by spoofing the `Host` header.

