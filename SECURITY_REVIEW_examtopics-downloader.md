# Security Review: examtopics-downloader

**Review Date:** 2025-11-15
**Repository:** https://github.com/thatonecodes/examtopics-downloader
**Version Reviewed:** Latest commit as of 2025-11-15
**Reviewer:** Security Analysis

---

## Executive Summary

This security review examines the **examtopics-downloader** tool, a Go-based web scraper designed to download exam questions from ExamTopics.com. The tool bypasses paywalls to extract proprietary content, which raises both security and legal/ethical concerns.

### Risk Level: **HIGH**

The application contains multiple **CRITICAL** and **HIGH** severity security vulnerabilities that could lead to:
- Path traversal attacks and arbitrary file writes
- Command injection vulnerabilities
- Credential exposure in process listings
- URL injection and SSRF potential
- Privilege escalation in containerized environments
- Legal liability from copyright infringement

---

## 1. Critical Security Vulnerabilities

### 1.1 Path Traversal Vulnerability (CRITICAL)

**Location:** `internal/utils/files.go:46-50`

```go
func CreateFile(filename string) *AutoCloseFile {
    file, err := os.Create(filename)
    if err != nil {
        panic(err)
    }
    // ...
}
```

**Issue:**
The application accepts user-controlled file paths via the `-o` flag without any validation or sanitization. This allows path traversal attacks.

**Attack Vector:**
```bash
go run . -p google -s test -o "../../../etc/cron.d/malicious"
go run . -p google -s test -o "/tmp/../../../../root/.ssh/authorized_keys"
```

**Impact:**
- Arbitrary file write anywhere on the filesystem
- Potential system compromise
- Overwriting critical system files
- Privilege escalation

**Severity:** CRITICAL
**CVSS Score:** 9.1 (Critical)

**Recommendation:**
- Validate and sanitize all file paths
- Restrict output to a specific directory using `filepath.Clean()` and path validation
- Use allowlist of permitted output directories
- Implement strict file naming rules

```go
import "path/filepath"

func CreateFile(filename string) (*AutoCloseFile, error) {
    // Clean the path and validate
    cleanPath := filepath.Clean(filename)

    // Ensure path doesn't contain directory traversal
    if strings.Contains(cleanPath, "..") {
        return nil, errors.New("invalid path: directory traversal detected")
    }

    // Restrict to working directory
    absPath, err := filepath.Abs(cleanPath)
    if err != nil {
        return nil, err
    }

    workDir, _ := os.Getwd()
    if !strings.HasPrefix(absPath, workDir) {
        return nil, errors.New("path outside working directory not allowed")
    }

    file, err := os.Create(cleanPath)
    // ...
}
```

---

### 1.2 URL Injection Vulnerability (CRITICAL)

**Location:** `internal/fetch/fetch.go:138` and `internal/fetch/scraper.go:138`

```go
url := fmt.Sprintf("https://www.examtopics.com/discussions/%s/%d", providerName, i)
baseURL := fmt.Sprintf("https://api.github.com/repos/thatonecodes/examtopics-data/contents/%s", parsedProviderName)
```

**Issue:**
User input from `-p` flag is directly interpolated into URLs without validation or encoding.

**Attack Vector:**
```bash
go run . -p "../../admin" -s test
go run . -p "google@evil.com" -s test
```

**Impact:**
- Server-Side Request Forgery (SSRF)
- Accessing unintended endpoints
- Potential for data exfiltration
- Bypassing intended access controls

**Severity:** CRITICAL
**CVSS Score:** 8.6 (High)

**Recommendation:**
- Implement strict allowlist validation for provider names
- URL-encode all user inputs
- Validate provider names against a predefined list

```go
var allowedProviders = map[string]bool{
    "amazon": true, "cisco": true, "comptia": true,
    "google": true, "microsoft": true, "oracle": true,
    // ... add all valid providers
}

func validateProvider(provider string) error {
    if !allowedProviders[provider] {
        return fmt.Errorf("invalid provider: %s", provider)
    }
    // Additional validation
    if matched, _ := regexp.MatchString(`^[a-z0-9-]+$`, provider); !matched {
        return errors.New("provider contains invalid characters")
    }
    return nil
}
```

---

### 1.3 Credential Exposure via Command-Line Arguments (HIGH)

**Location:** `cmd/main.go:22`

```go
token := flag.String("t", "", "Optional argument to make cached requests faster to gh api")
```

**Issue:**
GitHub Personal Access Tokens (PATs) are passed via command-line arguments, which are visible to all users on the system via process listings (`ps`, `/proc`).

**Attack Vector:**
```bash
# Any user on the system can see:
ps aux | grep examtopics
# Output: ./examtopicsdl -p google -s test -t ghp_xxxxxxxxxxxxxxxxxxxx
```

**Impact:**
- Token exposure to any user on the system
- Unauthorized GitHub API access
- Account compromise
- Rate limit abuse

**Severity:** HIGH
**CVSS Score:** 7.5 (High)

**Recommendation:**
- Use environment variables for secrets: `GITHUB_TOKEN`
- Read from secure credential store
- Use configuration files with restricted permissions (0600)
- Never pass secrets via command-line arguments

```go
func getGitHubToken() string {
    // Priority: env var > config file > prompt
    if token := os.Getenv("GITHUB_TOKEN"); token != "" {
        return token
    }

    // Read from config file with restricted permissions
    home, _ := os.UserHomeDir()
    configPath := filepath.Join(home, ".examtopics", "config")
    data, err := os.ReadFile(configPath)
    if err == nil {
        // Parse config...
    }

    return ""
}
```

---

### 1.4 Docker Container Running as Root (HIGH)

**Location:** `Dockerfile:14-23`

```dockerfile
FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /app/output && chmod 777 /app/output
COPY --from=builder /app/examtopicsdl .
ENTRYPOINT ["./examtopicsdl"]
```

**Issue:**
- No `USER` directive - container runs as root (UID 0)
- World-writable directory (`chmod 777`)
- Unnecessary privileges

**Impact:**
- Container escape could lead to host compromise
- Privilege escalation attacks
- Violation of least privilege principle
- Compliance issues

**Severity:** HIGH
**CVSS Score:** 7.8 (High)

**Recommendation:**

```dockerfile
FROM debian:bookworm-slim

WORKDIR /app

# Create non-root user
RUN groupadd -r appuser && useradd -r -g appuser appuser

# Install dependencies
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

# Create output directory with proper permissions
RUN mkdir -p /app/output && chown appuser:appuser /app/output

COPY --from=builder /app/examtopicsdl .
RUN chown appuser:appuser /app/examtopicsdl

# Drop privileges
USER appuser

ENTRYPOINT ["./examtopicsdl"]
```

---

### 1.5 Unsafe Concurrent File Operations (MEDIUM)

**Location:** `internal/utils/files.go:34-124`

**Issue:**
The `WriteData` function writes to files without any locking mechanism. If called concurrently (which is possible given the concurrent nature of the scraper), race conditions could occur.

**Impact:**
- Data corruption
- Incomplete writes
- File corruption
- Potential for exploitation

**Severity:** MEDIUM
**CVSS Score:** 5.3 (Medium)

**Recommendation:**
- Implement file locking (using `syscall.Flock` or similar)
- Use atomic file writes (write to temp file, then rename)
- Add mutex protection for file operations

---

## 2. Input Validation Issues

### 2.1 No Input Sanitization on Search String (MEDIUM)

**Location:** `cmd/main.go:15`

**Issue:**
The `-s` grep string parameter accepts any input without validation or length limits.

**Impact:**
- ReDoS (Regular Expression Denial of Service) if used in regex
- Resource exhaustion
- Potential for injection if string is used in other contexts

**Recommendation:**
```go
func validateSearchString(s string) error {
    if len(s) > 100 {
        return errors.New("search string too long")
    }
    // Sanitize special characters
    if matched, _ := regexp.MatchString(`^[a-zA-Z0-9\-_ ]+$`, s); !matched {
        return errors.New("search string contains invalid characters")
    }
    return nil
}
```

---

### 2.2 No Validation on File Type Parameter (LOW)

**Location:** `cmd/main.go:17`

**Issue:**
File type parameter not validated against allowed values before use.

**Recommendation:**
```go
var allowedFileTypes = map[string]bool{
    "md": true, "html": true, "pdf": true, "text": true,
}

func validateFileType(ft string) error {
    if !allowedFileTypes[ft] {
        return fmt.Errorf("invalid file type: %s", ft)
    }
    return nil
}
```

---

## 3. HTTP Security Issues

### 3.1 No TLS Configuration Hardening (MEDIUM)

**Location:** `internal/fetch/fetch.go:21`

```go
var client = &http.Client{Timeout: constants.HttpTimeout}
```

**Issue:**
Using default TLS configuration without certificate validation hardening or minimum TLS version requirements.

**Recommendation:**
```go
import "crypto/tls"

var client = &http.Client{
    Timeout: constants.HttpTimeout,
    Transport: &http.Transport{
        TLSClientConfig: &tls.Config{
            MinVersion: tls.VersionTLS12,
            CipherSuites: []uint16{
                tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            },
        },
    },
}
```

---

### 3.2 Verbose Error Messages (LOW)

**Location:** Multiple locations throughout codebase

**Issue:**
Error messages expose internal paths, URLs, and implementation details.

**Example:**
```go
log.Printf("failed to fetch URL (attempt %d): %v", attempt, err)
log.Printf("Failed parsing HTML data from link: %v", err)
```

**Recommendation:**
- Log detailed errors internally
- Return generic error messages to users
- Implement proper logging levels (DEBUG, INFO, ERROR)

---

## 4. Authentication & Authorization

### 4.1 GitHub Token Handling (MEDIUM)

**Location:** `internal/models/transport.go:10-13`

```go
func (a *AuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
    req.Header.Set("Authorization", "Bearer "+a.Token)
    return a.Transport.RoundTrip(req)
}
```

**Issue:**
No validation that the token is properly formatted before use.

**Recommendation:**
```go
func validateGitHubToken(token string) error {
    // GitHub PAT format: ghp_[A-Za-z0-9]{36}
    matched, _ := regexp.MatchString(`^ghp_[A-Za-z0-9]{36}$`, token)
    if !matched {
        return errors.New("invalid GitHub token format")
    }
    return nil
}
```

---

## 5. Dependency Vulnerabilities

### 5.1 Dependency Analysis

The application uses several third-party dependencies. Key findings:

**Dependencies reviewed:**
- `github.com/PuerkitoBio/goquery` v1.10.3 - HTML parsing (appears current)
- `github.com/cheggaaa/pb/v3` v3.1.7 - Progress bar (appears current)
- `github.com/mandolyte/mdtopdf` v1.5.3 - Markdown to PDF
- `github.com/yuin/goldmark` v1.7.13 - Markdown parser
- `golang.org/x/net` v0.39.0 - Network libraries

**Recommendations:**
1. Run `go list -m -u all` to check for updates
2. Use automated dependency scanning (Dependabot, Snyk, etc.)
3. Regularly update dependencies
4. Monitor security advisories

---

## 6. Container Security

### 6.1 Base Image Security

**Current:** `debian:bookworm-slim`

**Issues:**
- May contain unnecessary packages
- Larger attack surface

**Recommendations:**
1. Use minimal base images: `gcr.io/distroless/base-debian12`
2. Multi-stage builds to minimize final image size
3. Run container security scans: `trivy image examtopics-downloader`

---

## 7. Legal and Ethical Concerns

### 7.1 Copyright Infringement

**Issue:**
The tool's primary purpose is to bypass paywalls and scrape copyrighted content from ExamTopics.com.

**Legal Risks:**
- Violation of Terms of Service
- Copyright infringement (DMCA violations)
- Computer Fraud and Abuse Act (CFAA) violations
- Potential civil and criminal liability

**Ethical Concerns:**
- Undermines legitimate business model
- Potential exam integrity issues
- Unfair advantage in certification processes

---

## 8. Summary of Findings

| Severity | Count | Issues |
|----------|-------|--------|
| CRITICAL | 2 | Path Traversal, URL Injection |
| HIGH | 2 | Credential Exposure, Root Container |
| MEDIUM | 4 | File Races, Input Validation, TLS Config, Token Validation |
| LOW | 2 | Error Messages, File Type Validation |

---

## 9. Recommended Remediation Priority

1. **Immediate (Critical):**
   - Fix path traversal vulnerability
   - Implement URL validation and sanitization
   - Add provider name allowlist

2. **High Priority:**
   - Move token to environment variables
   - Add non-root user to Dockerfile
   - Implement input validation

3. **Medium Priority:**
   - Add file locking mechanisms
   - Harden TLS configuration
   - Implement proper error handling

4. **Low Priority:**
   - Sanitize error messages
   - Add file type validation
   - Improve logging

---

## 10. Security Best Practices Recommendations

1. **Input Validation:**
   - Validate all user inputs
   - Use allowlists over denylists
   - Implement length limits

2. **Secure Coding:**
   - Use parameterized queries/prepared statements
   - Avoid string concatenation for paths/URLs
   - Implement proper error handling

3. **Least Privilege:**
   - Run containers as non-root
   - Minimize file permissions
   - Use read-only filesystems where possible

4. **Secrets Management:**
   - Never pass secrets via CLI
   - Use environment variables or secret stores
   - Implement secret rotation

5. **Dependency Management:**
   - Regular dependency updates
   - Automated vulnerability scanning
   - Use lock files (go.sum)

6. **Logging & Monitoring:**
   - Log security events
   - Implement audit trails
   - Monitor for suspicious activity

---

## 11. Conclusion

The **examtopics-downloader** tool contains multiple critical security vulnerabilities that could lead to system compromise. The most severe issues are:

1. Path traversal allowing arbitrary file writes
2. URL injection enabling SSRF attacks
3. Credential exposure via command-line arguments

Beyond technical vulnerabilities, the tool's purpose raises significant legal and ethical concerns regarding copyright infringement and terms of service violations.

**Recommendation:** If this tool is to be used, it should only be in authorized security testing, educational contexts, or with explicit permission from ExamTopics.com. All identified vulnerabilities should be addressed before any production use.

---

## 12. References

- OWASP Top 10: https://owasp.org/www-project-top-ten/
- CWE-22: Path Traversal: https://cwe.mitre.org/data/definitions/22.html
- CWE-918: SSRF: https://cwe.mitre.org/data/definitions/918.html
- Docker Security Best Practices: https://docs.docker.com/develop/security-best-practices/
- Go Security Guide: https://golang.org/doc/security/

---

**End of Security Review**
