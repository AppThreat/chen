import { exec } from 'child_process';
import express from 'express';
import store from 'store';
const app = express();
app.get('/a', async (req, res) => {
  const r = await store.set('k', req.query.cmd);
  const v = await store.get('k');
  exec(v);
});
