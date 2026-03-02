package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/spf13/cobra"
)

var (
	target    string
	threads   int
	verbose   bool
	plugins  []string
)

var checks = map[string]func(string) bool{
	"sql injection": checkSQLi,
	"xss":          checkXSS,
	"open redirect": checkOpenRedirect,
	"cors":         checkCORS,
}

func main() {
	rootCmd := &cobra.Command{
		Use:   "vulnscanner",
		Short: "Web Vulnerability Scanner",
		Run:   runScan,
	}
	rootCmd.Flags().StringVarP(&target, "target", "t", "", "Target URL")
	rootCmd.Flags().IntVarP(&threads, "threads", "n", 10, "Concurrent checks")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.MarkFlagRequired("target")
	rootCmd.Execute()
}

func runScan(cmd *cobra.Command, args []string) {
	fmt.Printf("🔍 VulnScanner v1.0.0\n")
	fmt.Printf("   Target: %s\n\n", target)

	var wg sync.WaitGroup
	sem := make(chan struct{}, threads)
	var mu sync.Mutex
	found := map[string]bool{}

	for name, check := range checks {
		wg.Add(1)
		go func(name string, check func(string) bool) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			
			if check(target) {
				mu.Lock()
				found[name] = true
				mu.Unlock()
				fmt.Printf("   ✅ VULNERABLE: %s\n", name)
			} else if verbose {
				fmt.Printf("   ❌ Not vulnerable: %s\n", name)
			}
		}(name, check)
	}

	wg.Wait()
	
	fmt.Printf("\n📊 Results: %d vulnerabilities found\n", len(found))
	
	if len(found) == 0 {
		fmt.Println("   Target appears secure.")
	}
}

func checkSQLi(url string) bool {
	payloads := []string{
		"' OR '1'='1",
		"' OR '1'='1' --",
		"'; DROP TABLE users;--",
		"1' AND '1'='1",
		"1 OR 1=1",
	}
	
	for _, payload := range payloads {
		testURL := url + "?id=" + payload
		resp, err := http.Get(testURL)
		if err == nil {
			defer resp.Body.Close()
			body := strings.ToLower(string(readBody(resp)))
			if strings.Contains(body, "sql") || 
			   strings.Contains(body, "mysql") ||
			   strings.Contains(body, "syntax") ||
			   strings.Contains(body, "warning") ||
			   resp.StatusCode == 500 {
				return true
			}
		}
	}
	return false
}

func checkXSS(url string) bool {
	payloads := []string{
		"<script>alert(1)</script>",
		"<img src=x onerror=alert(1)>",
		"><script>alert(1)</script>",
		"'\"<script>alert(1)</script>",
	}
	
	for _, payload := range payloads {
		testURL := url + "?q=" + payload
		resp, err := http.Get(testURL)
		if err == nil {
			defer resp.Body.Close()
			body := readBody(resp)
			if strings.Contains(string(body), payload) {
				return true
			}
		}
	}
	return false
}

func checkOpenRedirect(url string) bool {
	payloads := []string{
		"//evil.com",
		"https://evil.com",
		"\\evil.com",
	}
	
	for _, payload := range payloads {
		testURL := url + "?next=" + payload
		resp, err := http.Get(testURL)
		if err == nil {
			defer resp.Body.Close()
			loc := resp.Header.Get("Location")
			if strings.Contains(loc, "evil.com") || 
			   strings.Contains(loc, payload) {
				return true
			}
		}
	}
	return false
}

func checkCORS(url string) bool {
	client := &http.Client{}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Origin", "https://evil.com")
	
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		ac := resp.Header.Get("Access-Control-Allow-Origin")
		if ac == "*" || ac == "https://evil.com" {
			return true
		}
	}
	return false
}

func readBody(resp *http.Response) []byte {
	buf := make([]byte, 1024)
	n, _ := resp.Body.Read(buf)
	return buf[:n]
}
