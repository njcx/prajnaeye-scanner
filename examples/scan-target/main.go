// Command scan-target is a deliberately vulnerable local server for
// testing prajnaeye scan. FOR LOCAL TESTING ONLY — never expose it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	flag.Parse()

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<html><head><title>TestShop</title></head><body>
<h1>TestShop</h1>
<a href="/search?q=widget">Search</a>
<a href="/api/users?id=1">Users API</a>
<a href="/admin">Admin</a>
<script src="/static/app.js"></script>
</body></html>`)
	})

	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// Vulnerable: reflected without encoding.
		fmt.Fprintf(w, "<html><body>Results for: %s</body></html>", q)
	})

	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			// Vulnerable: raw SQL error leaks driver details.
			http.Error(w, `{"error":"SQLSTATE[42000]: Syntax error: SELECT * FROM users WHERE id = '"+id+"' failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"name":"user-%s","email":"user%s@example.com"}`, id, id, id)
	})

	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "401 unauthorized", http.StatusUnauthorized)
	})

	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})

	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"openapi": "3.0.0",
			"info":    map[string]string{"title": "TestShop API", "version": "1.0"},
			"paths": map[string]any{
				"/api/users": map[string]any{"get": map[string]any{
					"parameters": []map[string]string{{"name": "id", "in": "query"}},
				}},
			},
		})
	})

	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch('/api/users?id=1'); console.log("v1.2.3");`)
	})

	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n")
	})

	log.Printf("scan-target listening on http://%s (local testing only)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
