const express = require('express');

const app = express();

app.get('/render', (req, res) => {
  const html = req.query.html;
  res.send(`<div id="out">${html}</div>`);
});
