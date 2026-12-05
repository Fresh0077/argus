function showBanner(): void {
  const el = document.getElementById('banner');
  const text = new URLSearchParams(location.search).get('msg') ?? '';
  if (el) {
    el.innerHTML = `<strong>${text}</strong>`;
  }
}

showBanner();
