# Rendering

1. **Prerender pages without personal data.** Export `prerender = true` in the page module.
   Cite `https://docs.example.com/router/page-options`.
2. **Stream slow parts.** Return a promise from the loader and show a placeholder.
   Cite `https://docs.example.com/router/streaming`.
3. **Split large bundles.** Use `import()` for editors, maps and charts, so that the browser
   downloads and runs that code only when the visitor opens them. Cite
   `https://docs.example.com/router/lazy`.
4. **Avoid layout shifts.** Give images a width and a height. Cite
   `https://docs.example.com/images/sizing`.
