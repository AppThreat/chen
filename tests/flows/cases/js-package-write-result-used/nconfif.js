const { exec } = require('child_process');
const express = require('express');
const nconf = require('nconf');
const app = express();
nconf.use('memory');
app.get('/a', (req, res) => {
  if (!nconf.set('tool:path', req.query.path)) {
    return res.status(500).end();
  }
  exec(nconf.get('tool:path'));
  res.end();
});
