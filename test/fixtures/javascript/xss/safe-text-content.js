// Safe: textContent instead of innerHTML
function renderComment(comment) {
  const el = document.getElementById("comment");
  el.textContent = comment.text;
}

// Safe: Static innerHTML
function renderLogo() {
  const el = document.getElementById("logo");
  el.innerHTML = "<img src='/logo.png' alt='Logo' />";
}
