// Show/hide password (login page)
document.addEventListener("click", (ev) => {
  const btn = ev.target.closest(".reveal");
  if (!btn) return;
  const input = document.getElementById(btn.getAttribute("aria-controls"));
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  input.classList.toggle("has-reveal", true);
  btn.setAttribute("aria-pressed", String(show));
  btn.title = show ? btn.dataset.hide : btn.dataset.show;
  btn.setAttribute("aria-label", btn.title);
  input.focus();
});
