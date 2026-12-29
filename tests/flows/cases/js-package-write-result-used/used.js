import { exec } from 'child_process';
import express from 'express';
import store from 'store';
const app = express();
app.get('/a', (req, res) => {
  const ok = store.set('k', req.query.cmd);
  console.log(ok);
  exec(store.get('k'));
});
