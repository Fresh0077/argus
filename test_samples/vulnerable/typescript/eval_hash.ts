function runFromHash(): void {
  const code = decodeURIComponent(location.hash.slice(1));
  eval(code);
}

runFromHash();
