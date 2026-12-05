package main

import (
	"net/http"
	"text/template"
)

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	tmpl := template.Must(template.New("hello").Parse("<h1>Hello {{.}}</h1>"))
	tmpl.Execute(w, name)
}
