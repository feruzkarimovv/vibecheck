// Vulnerable: innerHTML with user input
function renderComment(comment) {
  const el = document.getElementById("comment");
  el.innerHTML = comment.text;
}

function renderSearch(query) {
  document.getElementById("results").innerHTML = `<p>Results for: ${query}</p>`;
}

function writeContent(content) {
  document.write(content);
}
