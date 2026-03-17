// Safe: Math.random() in non-security context
function shuffleCards(cards) {
  return cards.sort(() => Math.random() - 0.5);
}

function getRandomColor() {
  return "#" + Math.random().toString(16).slice(2, 8);
}
