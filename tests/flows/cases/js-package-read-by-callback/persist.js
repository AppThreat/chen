import { exec } from 'child_process';
import express from 'express';
import storage from 'node-persist';
const app = express();
app.get('/a', async (req, res) => {
  await storage.setItem('cmd', req.query.cmd);
  storage.getItem('cmd').then((cmd) => exec(cmd));
  res.end();
});
