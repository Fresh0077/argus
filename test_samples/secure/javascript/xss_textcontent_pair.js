function render() {
  const hash = decodeURIComponent(location.hash.slice(1));
  const out = document.getElementById('out');
  if (out) {
    out.textContent = hash;
  }
}

render();
