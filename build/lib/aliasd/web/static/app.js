// aliasd UI helpers (no inline scripts: the Content-Security-Policy forbids them)
document.addEventListener("click", (e) => {
  const el = e.target.closest("code.addr");
  if (el) {
    navigator.clipboard.writeText(el.textContent.trim());
    el.title = "kopiert";
  }
});
document.addEventListener("submit", (e) => {
  const form = e.target.closest("form[data-confirm]");
  if (form && !window.confirm(form.dataset.confirm)) e.preventDefault();
});
document.addEventListener("htmx:afterRequest", (e) => {
  if (e.detail.successful && e.detail.elt.matches("form[data-reset]")) e.detail.elt.reset();
});
