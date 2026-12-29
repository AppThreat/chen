import { exec } from 'child_process';
import express from 'express';
const app = express();
app.get('/a', (req, res) => {
  let v = req.query.c;
  switch (req.query.t) {
    case 'n': v = parseInt(v, 10); break;
    default: break;
  }
  exec('kill ' + v);
});
