const { exec } = require('child_process');
const express = require('express');
const cache = require('memory-cache');
const app = express();
app.get('/a', (req, res) => {
  const value = cache.put('cmd', req.query.cmd);
  console.log(value);
  exec(cache.get('cmd'));
});
