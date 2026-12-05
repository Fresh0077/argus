function render() {
  const hash = decodeURIComponent(location.hash.slice(1));
  document.write('<h1>' + hash + '</h1>');
}

render();
