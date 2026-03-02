# VulnScanner 🔓

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Web vulnerability scanner**

</div>

## Overview

VulnScanner performs security testing for common web vulnerabilities including SQL injection, XSS, open redirect, and CORS misconfigurations.

## Features

| Feature | Description |
|---------|-------------|
| 🔴 **SQLi** | SQL Injection detection |
| 🟡 **XSS** | Cross-Site Scripting |
| 🔵 **Open Redirect** | Redirect validation |
| 🟢 **CORS** | CORS misconfiguration |
| 📊 **JSON** | Structured output |

## Installation

```bash
go install github.com/buildermaleon/vulnscanner@latest
```

## Quick Start

```bash
# Scan target URL
vulnscanner -t "https://example.com/login"

# Verbose output
vulnscanner -t "https://example.com" -v
```

## Usage

```
Flags:
  -t, --target string    Target URL (required)
  -n, --threads int      Concurrent checks (default 10)
  -v, --verbose          Verbose output
```

## Checks Performed

| Check | Description |
|-------|-------------|
| SQL Injection | Error-based and boolean-based |
| XSS | Reflected and stored |
| Open Redirect | Header injection |
| CORS | Wildcard origin, misconfig |

## Examples

```bash
$ vulnscanner -t "https://example.com/page?id=1"
🔍 VulnScanner v1.0.0
   Target: https://example.com/page?id=1

   ✅ VULNERABLE: sql injection
   ❌ Not vulnerable: xss
   ❌ Not vulnerable: open redirect
   ❌ Not vulnerable: cors

📊 Results: 1 vulnerabilities found
```

## Integration

```bash
# CI/CD pipeline
vulnscanner -t "https://staging.example.com" | jq '.vulnerabilities'
```

## License

MIT License - see [LICENSE](LICENSE)

---

<div align="center">

Built with 🔥 by [Anvil](https://github.com/buildermaleon)

</div>
